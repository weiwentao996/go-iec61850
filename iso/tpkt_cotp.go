package iso

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

const (
	tpktVersion     = 0x03
	cotpCR          = 0xE0
	cotpCC          = 0xD0
	cotpDR          = 0x80
	cotpDT          = 0xF0
	cotpEOT         = 0x80
	maxCOTPAssembly = 4 * 1024 * 1024 // 4 MiB safety cap
)

// writeTPKT writes a single RFC 1006 TPKT frame.
func writeTPKT(w io.Writer, payload []byte) error {
	total := 4 + len(payload)
	if total > 0xFFFF {
		return fmt.Errorf("iso/tpkt: frame too large (%d bytes)", total)
	}
	frame := make([]byte, total)
	frame[0] = tpktVersion
	frame[1] = 0x00
	binary.BigEndian.PutUint16(frame[2:4], uint16(total))
	copy(frame[4:], payload)
	_, err := w.Write(frame)
	return err
}

// readTPKT reads one RFC 1006 TPKT frame and returns its payload (COTP TPDU).
func readTPKT(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != tpktVersion {
		return nil, fmt.Errorf("iso/tpkt: unexpected version 0x%02x", hdr[0])
	}
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < 4 {
		return nil, fmt.Errorf("iso/tpkt: invalid length %d", total)
	}
	payload := make([]byte, total-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// cotpHandshake performs COTP CR/CC exchange and returns the negotiated max TPDU size.
func cotpHandshake(conn net.Conn, localTSEL, remoteTSEL []byte) (int, error) {
	if len(localTSEL) == 0 {
		localTSEL = []byte{0x00, 0x01}
	}
	if len(remoteTSEL) == 0 {
		remoteTSEL = []byte{0x00, 0x01}
	}

	// Build COTP CR TPDU:
	// [LI] [CR=0xE0] [DstRef=0x0000] [SrcRef=0x0001] [Class=0x00]
	// Parameters:
	//   0xC0 0x01 0x0A (TPDU size = 1024; 0x0D = 8192)
	//   0xC1 <len> <localTSEL>  (Calling TSAP)
	//   0xC2 <len> <remoteTSEL> (Called TSAP)
	var params []byte
	params = append(params, 0xC0, 0x01, 0x0A) // propose 1024-byte TPDU (widely accepted by all IEDs)
	params = append(params, 0xC1, byte(len(localTSEL)))
	params = append(params, localTSEL...)
	params = append(params, 0xC2, byte(len(remoteTSEL)))
	params = append(params, remoteTSEL...)

	li := 6 + len(params)
	cr := make([]byte, 0, 1+li)
	cr = append(cr, byte(li), cotpCR, 0x00, 0x00, 0x00, 0x01, 0x00)
	cr = append(cr, params...)

	if err := writeTPKT(conn, cr); err != nil {
		return 0, fmt.Errorf("iso/cotp: write CR: %w", err)
	}

	cc, err := readTPKT(conn)
	if err != nil {
		return 0, fmt.Errorf("iso/cotp: read CC: %w", err)
	}
	if len(cc) < 7 {
		return 0, fmt.Errorf("iso/cotp: CC too short (%d bytes)", len(cc))
	}
	pduType := cc[1] & 0xF0
	if pduType == cotpDR {
		return 0, errors.New("iso/cotp: connection rejected (DR)")
	}
	if pduType != cotpCC {
		return 0, fmt.Errorf("iso/cotp: expected CC (0xD0), got 0x%02x", cc[1])
	}

	tpduSize := 1024
	headerEnd := 1 + int(cc[0])
	if headerEnd > len(cc) {
		headerEnd = len(cc)
	}
	// Parse optional CC parameters.
	for pos := 7; pos+2 <= headerEnd; {
		pCode := cc[pos]
		pLen := int(cc[pos+1])
		pos += 2
		if pos+pLen > headerEnd {
			break
		}
		if pCode == 0xC0 && pLen == 1 {
			exp := cc[pos]
			if exp >= 7 && exp <= 15 {
				tpduSize = 1 << exp
			}
		}
		pos += pLen
	}
	return tpduSize, nil
}

// sendCOTPData sends a payload split across one or more COTP DT TPDUs with EOT on the last fragment.
func sendCOTPData(w io.Writer, maxTPDU int, payload []byte) error {
	if maxTPDU < 128 {
		maxTPDU = 1024
	}
	// Each DT TPDU has a 3-byte header: [LI=0x02] [DT=0xF0] [EOT|NR].
	maxChunk := maxTPDU - 3
	if len(payload) == 0 {
		return writeTPKT(w, []byte{0x02, cotpDT, cotpEOT})
	}
	for offset := 0; offset < len(payload); offset += maxChunk {
		end := offset + maxChunk
		flags := byte(0x00)
		if end >= len(payload) {
			end = len(payload)
			flags = cotpEOT
		}
		tpdu := make([]byte, 3+(end-offset))
		tpdu[0] = 0x02
		tpdu[1] = cotpDT
		tpdu[2] = flags
		copy(tpdu[3:], payload[offset:end])
		if err := writeTPKT(w, tpdu); err != nil {
			return err
		}
	}
	return nil
}

// recvCOTPData reads and reassembles COTP DT fragments until EOT is set.
func recvCOTPData(r io.Reader) ([]byte, error) {
	var assembled []byte
	for {
		tpdu, err := readTPKT(r)
		if err != nil {
			return nil, err
		}
		if len(tpdu) < 2 {
			return nil, fmt.Errorf("iso/cotp: truncated TPDU (%d bytes)", len(tpdu))
		}
		li := int(tpdu[0])
		pduType := tpdu[1] & 0xF0
		if pduType == cotpDR {
			return nil, io.EOF
		}
		if pduType != cotpDT {
			return nil, fmt.Errorf("iso/cotp: expected DT (0xF0), got 0x%02x", tpdu[1])
		}
		if len(tpdu) < 3 || 1+li > len(tpdu) {
			return nil, fmt.Errorf("iso/cotp: invalid DT header li=%d len=%d", li, len(tpdu))
		}
		eot := (tpdu[2] & cotpEOT) != 0
		chunk := tpdu[1+li:]
		if len(assembled)+len(chunk) > maxCOTPAssembly {
			return nil, errors.New("iso/cotp: reassembled payload exceeds 4 MiB safety cap")
		}
		assembled = append(assembled, chunk...)
		if eot {
			return assembled, nil
		}
	}
}
