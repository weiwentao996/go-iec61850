package iso

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/weiwentao996/go-iec61850/ber"
)

// Standard ISO / IEC 61850 OIDs (content octets without tag/length).
var (
	oidACSE        = []byte{0x52, 0x01, 0x00, 0x01}       // 2.2.1.0.1 (ISO 8650-1 ACSE)
	oidMMSAbstract = []byte{0x28, 0xCA, 0x22, 0x02, 0x01} // 1.0.9506.2.1 (MMS abstract syntax)
	oidBERTransfer = []byte{0x51, 0x01}                   // 2.1.1 (ASN.1 BER)
	oidMMSAppCtx   = []byte{0x28, 0xCA, 0x22, 0x02, 0x03} // 1.0.9506.2.3 (MMS app context)
)

const (
	ctxIDACSE = 1
	ctxIDMMS  = 3
)

// ---------------- ISO 8327 Session Layer ----------------

func appendSessionLI(dst []byte, length int) []byte {
	if length <= 254 {
		return append(dst, byte(length))
	}
	return append(dst, 0xFF, byte(length>>8), byte(length))
}

func readSessionLI(b []byte, pos int) (int, int, error) {
	if pos >= len(b) {
		return 0, pos, errors.New("iso/session: truncated LI")
	}
	if b[pos] != 0xFF {
		return int(b[pos]), pos + 1, nil
	}
	if pos+3 > len(b) {
		return 0, pos, errors.New("iso/session: truncated extended LI")
	}
	return int(binary.BigEndian.Uint16(b[pos+1 : pos+3])), pos + 3, nil
}

// encodeSessionConnect builds an ISO 8327 CONNECT SPDU (code 13) carrying the Presentation CP-type.
func encodeSessionConnect(localSSEL, remoteSSEL, presPayload []byte) []byte {
	if len(localSSEL) == 0 {
		localSSEL = []byte{0x00, 0x01}
	}
	if len(remoteSSEL) == 0 {
		remoteSSEL = []byte{0x00, 0x01}
	}

	var body []byte
	// Connect/Accept Item (PGI 5): Protocol Options (19: 0x00) + Version Number (22: 0x02 = v2)
	body = append(body, 5, 6, 19, 1, 0x00, 22, 1, 0x02)
	// Session User Requirements (PI 20): Duplex (0x00, 0x02)
	body = append(body, 20, 2, 0x00, 0x02)
	// Calling Session Selector (PI 51)
	body = append(body, 51, byte(len(localSSEL)))
	body = append(body, localSSEL...)
	// Called Session Selector (PI 52)
	body = append(body, 52, byte(len(remoteSSEL)))
	body = append(body, remoteSSEL...)
	// User Data (PGI 193)
	body = append(body, 193)
	body = appendSessionLI(body, len(presPayload))
	body = append(body, presPayload...)

	out := make([]byte, 0, len(body)+4)
	out = append(out, 13) // CONNECT SPDU
	out = appendSessionLI(out, len(body))
	out = append(out, body...)
	return out
}

// decodeSessionAccept parses an ISO 8327 ACCEPT SPDU (code 14) and returns its User Data payload.
func decodeSessionAccept(spdu []byte) ([]byte, error) {
	if len(spdu) < 2 {
		return nil, errors.New("iso/session: truncated SPDU")
	}
	code := spdu[0]
	if code == 12 {
		return nil, errors.New("iso/session: connection refused (RF SPDU)")
	}
	if code == 25 {
		return nil, errors.New("iso/session: connection aborted (AB SPDU)")
	}
	if code != 14 {
		return nil, fmt.Errorf("iso/session: expected ACCEPT SPDU (14), got %d", code)
	}
	totalLen, pos, err := readSessionLI(spdu, 1)
	if err != nil {
		return nil, err
	}
	end := pos + totalLen
	if end > len(spdu) {
		end = len(spdu)
	}

	for pos < end {
		pi := spdu[pos]
		pos++
		li, nextPos, err := readSessionLI(spdu, pos)
		if err != nil {
			return nil, err
		}
		pos = nextPos
		if pos+li > end {
			return nil, errors.New("iso/session: parameter length exceeds SPDU")
		}
		if pi == 193 || pi == 194 { // User Data / Extended User Data
			return spdu[pos : pos+li], nil
		}
		pos += li
	}
	return nil, errors.New("iso/session: ACCEPT SPDU missing user data")
}

// encodeSessionData wraps a Presentation data PDU in ISO 8327 Give-Tokens + Data-Transfer SPDUs.
func encodeSessionData(presData []byte) []byte {
	out := make([]byte, 4+len(presData))
	out[0] = 0x01 // GT SPDU
	out[1] = 0x00 // LI = 0
	out[2] = 0x01 // DT SPDU
	out[3] = 0x00 // LI = 0
	copy(out[4:], presData)
	return out
}

// decodeSessionData strips ISO 8327 GT/DT headers and returns the Presentation user data.
func decodeSessionData(spdu []byte) ([]byte, error) {
	if len(spdu) < 2 {
		return nil, errors.New("iso/session: truncated data SPDU")
	}
	pos := 0
	for pos < len(spdu) {
		code := spdu[pos]
		li, nextPos, err := readSessionLI(spdu, pos+1)
		if err != nil {
			return nil, err
		}
		pos = nextPos + li
		if pos > len(spdu) {
			return nil, errors.New("iso/session: SPDU header exceeds buffer")
		}
		if code == 9 || code == 10 || code == 25 { // FINISH / DISCONNECT / ABORT
			return nil, errors.New("iso/session: peer closed session")
		}
		// Standard GT (1, LI=0) + DT (1, LI=0) leaves the payload immediately after DT header.
		if code == 1 && pos < len(spdu) && spdu[pos] != 0x01 {
			return spdu[pos:], nil
		}
		// Handle case where there was only DT (1, LI=0) without GT, or after GT+DT payload starts with 0x61.
		if pos >= 4 && code == 1 {
			return spdu[pos:], nil
		}
	}
	return nil, errors.New("iso/session: no payload in data SPDU")
}

// ---------------- ISO 8823 Presentation Layer ----------------

// encodePresentationConnect builds CP-type (0x31) containing ACSE AARQ in Presentation User-Data.
func encodePresentationConnect(localPSEL, remotePSEL, acseAARQ []byte) []byte {
	if len(localPSEL) == 0 {
		localPSEL = []byte{0x00, 0x00, 0x00, 0x01}
	}
	if len(remotePSEL) == 0 {
		remotePSEL = []byte{0x00, 0x00, 0x00, 0x01}
	}

	// [0] mode-selector ::= SET { [0] mode-value = normal-mode(1) }
	modeSel := ber.EncodeContext(0, ber.EncodeContextPrimitive(0, []byte{0x01}))

	// Presentation context definition list [4]:
	//   Context 1: ACSE (2.2.1.0.1) + BER (2.1.1)
	//   Context 3: MMS  (1.0.9506.2.1) + BER (2.1.1)
	ctx1 := ber.EncodeSequence(
		ber.EncodeRawTLV(0x02, []byte{ctxIDACSE}),
		ber.EncodeRawTLV(0x06, oidACSE),
		ber.EncodeSequence(ber.EncodeRawTLV(0x06, oidBERTransfer)),
	)
	ctx3 := ber.EncodeSequence(
		ber.EncodeRawTLV(0x02, []byte{ctxIDMMS}),
		ber.EncodeRawTLV(0x06, oidMMSAbstract),
		ber.EncodeSequence(ber.EncodeRawTLV(0x06, oidBERTransfer)),
	)
	ctxList := ber.EncodeContext(4, ctx1, ctx3)

	// Fully-encoded-data (0x61) carrying ACSE AARQ on context 1.
	userData := encodePresentationUserData(ctxIDACSE, acseAARQ)

	// [2] normal-mode-parameters
	normalMode := ber.EncodeContext(2,
		ber.EncodeContextPrimitive(1, localPSEL),
		ber.EncodeContextPrimitive(2, remotePSEL),
		ctxList,
		userData,
	)

	// CP-type (SET 0x31)
	inner := append(modeSel, normalMode...)
	return ber.EncodeRawTLV(0x31, inner)
}

// encodePresentationUserData wraps payload in ISO 8823 Fully-encoded-data (Application 1 = 0x61).
func encodePresentationUserData(ctxID byte, payload []byte) []byte {
	pdv := ber.EncodeSequence(
		ber.EncodeRawTLV(0x02, []byte{ctxID}),
		ber.EncodeContext(0, payload), // [0] single-ASN1-type
	)
	return ber.EncodeRawTLV(0x61, pdv)
}

// decodePresentationConnectAccept parses CPA-PP (0x31) and extracts the ACSE AARE payload and negotiated MMS context ID.
func decodePresentationConnectAccept(buf []byte) (acseAARE []byte, mmsCtxID byte, err error) {
	mmsCtxID = ctxIDMMS
	el, _, err := ber.DecodeOne(buf)
	if err != nil {
		return nil, mmsCtxID, fmt.Errorf("iso/presentation: decode CPA-PP: %w", err)
	}
	kids, err := el.ParseChildren()
	if err != nil {
		return nil, mmsCtxID, err
	}
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 2 { // normal-mode-parameters
			nKids, err := k.ParseChildren()
			if err != nil {
				return nil, mmsCtxID, err
			}
			for _, nk := range nKids {
				if nk.Class == ber.ClassApplication && nk.Tag == 1 { // Fully-encoded-data (0x61)
					payload, _, pErr := decodePresentationUserData(ber.EncodeRawTLV(0x61, nk.Value))
					if pErr != nil {
						return nil, mmsCtxID, pErr
					}
					return payload, mmsCtxID, nil
				}
			}
		}
	}
	return nil, mmsCtxID, errors.New("iso/presentation: CPA-PP missing user-data")
}

// decodePresentationUserData unwraps Fully-encoded-data (0x61) -> PDV-list (0x30) -> [0] single-ASN1-type / [1] octet-aligned.
func decodePresentationUserData(buf []byte) (payload []byte, ctxID byte, err error) {
	el, _, err := ber.DecodeOne(buf)
	if err != nil {
		return nil, 0, fmt.Errorf("iso/presentation: decode user-data: %w", err)
	}
	if el.Class != ber.ClassApplication || el.Tag != 1 {
		return nil, 0, fmt.Errorf("iso/presentation: expected 0x61 user-data, got 0x%02x", el.RawTag)
	}
	pdvs, err := el.ParseChildren()
	if err != nil || len(pdvs) == 0 {
		return nil, 0, errors.New("iso/presentation: empty PDV-list")
	}
	fields, err := pdvs[0].ParseChildren()
	if err != nil {
		return nil, 0, err
	}
	for _, f := range fields {
		if f.Class == ber.ClassUniversal && f.Tag == ber.TagInteger {
			ctxID = byte(ber.DecodeInt(f.Value))
		} else if f.Class == ber.ClassContext && (f.Tag == 0 || f.Tag == 1) {
			payload = f.Value
		}
	}
	if len(payload) == 0 {
		return nil, ctxID, errors.New("iso/presentation: PDV-list missing presentation-data-values")
	}
	return payload, ctxID, nil
}

// ---------------- ISO 8650-1 ACSE Layer ----------------

// encodeACSEAARQ builds an AARQ-apdu (Application 0 = 0x60) carrying MMS Initiate-Request.
func encodeACSEAARQ(params Params, mmsInitiateReq []byte) ([]byte, error) {
	var fields []byte

	// [0] protocol-version = version1 (bitstring 0x07 0x80) - optional, omitted or included
	// [1] application-context-name = 1.0.9506.2.3 (MMS)
	fields = append(fields, ber.EncodeContext(1, ber.EncodeRawTLV(0x06, oidMMSAppCtx))...)

	// [2] called-AP-title & [3] called-AE-qualifier (remote IED)
	if params.RemoteAPTitle != "" {
		oid, err := ber.EncodeOIDBytes(params.RemoteAPTitle)
		if err != nil {
			return nil, fmt.Errorf("iso/acse: remote AP-Title: %w", err)
		}
		fields = append(fields, ber.EncodeContext(2, ber.EncodeRawTLV(0x06, oid))...)
		fields = append(fields, ber.EncodeContext(3, ber.EncodeRawTLV(0x02, ber.EncodeIntBytes(int64(params.RemoteAEQualifier))))...)
	}

	// [6] calling-AP-title & [7] calling-AE-qualifier (local client)
	localAP := params.LocalAPTitle
	localAE := params.LocalAEQualifier
	if localAP == "" {
		localAP = "1.1.1.999.1"
		localAE = 12
	}
	if oid, err := ber.EncodeOIDBytes(localAP); err == nil {
		fields = append(fields, ber.EncodeContext(6, ber.EncodeRawTLV(0x06, oid))...)
		fields = append(fields, ber.EncodeContext(7, ber.EncodeRawTLV(0x02, ber.EncodeIntBytes(int64(localAE))))...)
	}

	// [30] user-information ::= SEQUENCE OF EXTERNAL (0x28)
	//   indirect-reference INTEGER = 3 (ctxIDMMS)
	//   encoding [0] single-ASN1-type = mmsInitiateReq
	ext := ber.EncodeRawTLV(0x28, append(
		ber.EncodeRawTLV(0x02, []byte{ctxIDMMS}),
		ber.EncodeContext(0, mmsInitiateReq)...,
	))
	fields = append(fields, ber.EncodeContext(30, ext)...)

	return ber.EncodeTLV(ber.ClassApplication, true, 0, fields), nil
}

// decodeACSEAARE parses an AARE-apdu (Application 1 = 0x61) and extracts MMS Initiate-Response.
func decodeACSEAARE(buf []byte) ([]byte, error) {
	el, _, err := ber.DecodeOne(buf)
	if err != nil {
		return nil, fmt.Errorf("iso/acse: decode AARE: %w", err)
	}
	if el.Class != ber.ClassApplication || el.Tag != 1 {
		return nil, fmt.Errorf("iso/acse: expected AARE (0x61), got 0x%02x", el.RawTag)
	}
	kids, err := el.ParseChildren()
	if err != nil {
		return nil, err
	}

	var result int64 = -1
	var mmsRsp []byte
	for _, k := range kids {
		if k.Class != ber.ClassContext {
			continue
		}
		switch k.Tag {
		case 2: // [2] result (INTEGER: 0 = accepted)
			sub, sErr := k.ParseChildren()
			if sErr == nil && len(sub) > 0 {
				result = ber.DecodeInt(sub[0].Value)
			}
		case 30: // [30] user-information -> EXTERNAL (0x28) -> [0] single-ASN1-type
			exts, sErr := k.ParseChildren()
			if sErr == nil && len(exts) > 0 {
				extFields, eErr := exts[0].ParseChildren()
				if eErr == nil {
					for _, ef := range extFields {
						if ef.Class == ber.ClassContext && (ef.Tag == 0 || ef.Tag == 1) {
							mmsRsp = ef.Value
						}
					}
				}
			}
		}
	}

	if result != 0 {
		return nil, fmt.Errorf("iso/acse: association rejected by server (result=%d)", result)
	}
	if len(mmsRsp) == 0 {
		return nil, errors.New("iso/acse: AARE missing MMS initiate response")
	}
	return mmsRsp, nil
}
