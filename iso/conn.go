package iso

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// Params configures TCP and ISO 7-layer addressing parameters.
type Params struct {
	Host              string
	Port              int
	ConnectTimeout    time.Duration
	RemoteAPTitle     string
	RemoteAEQualifier int
	LocalAPTitle      string
	LocalAEQualifier  int
	RemotePSEL        []byte
	LocalPSEL         []byte
	RemoteSSEL        []byte
	LocalSSEL         []byte
	RemoteTSEL        []byte
	LocalTSEL         []byte
	PacketHook        func(dir string, raw []byte)
}

// Conn represents an established ISO/ACSE/Presentation/Session/COTP connection carrying MMS PDUs.
type Conn struct {
	tcp       net.Conn
	maxTPDU   int
	mmsCtxID  byte
	writeMu   sync.Mutex
	closeOnce sync.Once
	hook      func(dir string, raw []byte)
}

// Dial connects TCP, runs COTP CR/CC, Session CN/AC, Presentation CP/CPA, and ACSE AARQ/AARE
// carrying mmsInitiateReq, and returns the live Conn along with the server's mmsInitiateRsp bytes.
func Dial(params Params, mmsInitiateReq []byte) (*Conn, []byte, error) {
	if params.Port <= 0 {
		params.Port = 102
	}
	timeout := params.ConnectTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	addr := net.JoinHostPort(params.Host, fmt.Sprintf("%d", params.Port))
	tcp, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, nil, fmt.Errorf("iso: tcp dial %s: %w", addr, err)
	}
	if tc, ok := tcp.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	// Enforce deadline during the entire handshake.
	_ = tcp.SetDeadline(time.Now().Add(timeout))

	// 1. COTP CR/CC handshake.
	maxTPDU, err := cotpHandshake(tcp, params.LocalTSEL, params.RemoteTSEL)
	if err != nil {
		_ = tcp.Close()
		return nil, nil, err
	}

	// 2. Build ACSE AARQ -> Presentation CP-type -> Session CONNECT SPDU.
	aarq, err := encodeACSEAARQ(params, mmsInitiateReq)
	if err != nil {
		_ = tcp.Close()
		return nil, nil, err
	}
	cp := encodePresentationConnect(params.LocalPSEL, params.RemotePSEL, aarq)
	cn := encodeSessionConnect(params.LocalSSEL, params.RemoteSSEL, cp)

	if params.PacketHook != nil {
		params.PacketHook("TX_INIT", mmsInitiateReq)
	}
	if err := sendCOTPData(tcp, maxTPDU, cn); err != nil {
		_ = tcp.Close()
		return nil, nil, fmt.Errorf("iso: send connect SPDU: %w", err)
	}

	// 3. Receive Session ACCEPT -> Presentation CPA-PP -> ACSE AARE -> MMS Initiate-Response.
	acSPDU, err := recvCOTPData(tcp)
	if err != nil {
		_ = tcp.Close()
		return nil, nil, fmt.Errorf("iso: recv accept SPDU: %w", err)
	}
	cpaBytes, err := decodeSessionAccept(acSPDU)
	if err != nil {
		_ = tcp.Close()
		return nil, nil, err
	}
	aareBytes, mmsCtxID, err := decodePresentationConnectAccept(cpaBytes)
	if err != nil {
		_ = tcp.Close()
		return nil, nil, err
	}
	mmsInitRsp, err := decodeACSEAARE(aareBytes)
	if err != nil {
		_ = tcp.Close()
		return nil, nil, err
	}
	if params.PacketHook != nil {
		params.PacketHook("RX_INIT", mmsInitRsp)
	}

	// Clear handshake deadline for steady-state long-lived connection.
	_ = tcp.SetDeadline(time.Time{})

	return &Conn{
		tcp:      tcp,
		maxTPDU:  maxTPDU,
		mmsCtxID: mmsCtxID,
		hook:     params.PacketHook,
	}, mmsInitRsp, nil
}

// SendMMS sends a single MMS PDU wrapped in Presentation User-Data -> Session GT/DT -> COTP DT -> TPKT.
func (c *Conn) SendMMS(mmsPDU []byte) error {
	pres := encodePresentationUserData(c.mmsCtxID, mmsPDU)
	sess := encodeSessionData(pres)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.hook != nil {
		c.hook("TX_MMS", mmsPDU)
	}
	_ = c.tcp.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := sendCOTPData(c.tcp, c.maxTPDU, sess)
	_ = c.tcp.SetWriteDeadline(time.Time{})
	return err
}

// RecvMMS reads the next MMS PDU from the connection.
func (c *Conn) RecvMMS() ([]byte, error) {
	spdu, err := recvCOTPData(c.tcp)
	if err != nil {
		return nil, err
	}
	presBytes, err := decodeSessionData(spdu)
	if err != nil {
		return nil, err
	}
	mmsPDU, _, err := decodePresentationUserData(presBytes)
	if err != nil {
		return nil, err
	}
	if c.hook != nil {
		c.hook("RX_MMS", mmsPDU)
	}
	return mmsPDU, nil
}

// Close closes the underlying TCP connection.
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.tcp != nil {
			err = c.tcp.Close()
		}
	})
	return err
}
