package mms

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/weiwentao996/go-iec61850/ber"
	"github.com/weiwentao996/go-iec61850/iso"
)

// InfoReportHandler is invoked asynchronously when an MMS InformationReport arrives.
type InfoReportHandler func(ir *InformationReport)

// CloseHandler is invoked when the underlying MMS/ISO connection closes.
type CloseHandler func(err error)

type pendingCall struct {
	ch chan callResult
}

type callResult struct {
	svc ber.Element
	err error
}

// Client is a concurrency-safe pure-Go ISO 9506 MMS client.
type Client struct {
	conn           *iso.Conn
	maxPDUSize     uint32
	requestTimeout time.Duration
	nextInvokeID   uint32

	mu       sync.Mutex
	pending  map[uint32]*pendingCall
	closed   bool
	onReport InfoReportHandler
	onClose  CloseHandler
}

// Dial connects over ISO/ACSE/MMS and negotiates Initiate-Request/Response.
func Dial(params iso.Params, requestTimeout time.Duration, onReport InfoReportHandler, onClose CloseHandler) (*Client, error) {
	if requestTimeout <= 0 {
		requestTimeout = 5 * time.Second
	}
	initReq := EncodeInitiateRequest(65000)
	conn, initRsp, err := iso.Dial(params, initReq)
	if err != nil {
		return nil, err
	}
	maxPDU, err := DecodeInitiateResponse(initRsp)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	c := &Client{
		conn:           conn,
		maxPDUSize:     maxPDU,
		requestTimeout: requestTimeout,
		pending:        make(map[uint32]*pendingCall),
		onReport:       onReport,
		onClose:        onClose,
	}
	go c.recvLoop()
	return c, nil
}

// SetReportHandler updates the unconfirmed InformationReport callback safely.
func (c *Client) SetReportHandler(fn InfoReportHandler) {
	c.mu.Lock()
	c.onReport = fn
	c.mu.Unlock()
}

// IsClosed returns true once the MMS connection has been closed or lost.
func (c *Client) IsClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// Close sends a best-effort Conclude and tears down the ISO connection.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	pending := c.pending
	c.pending = make(map[uint32]*pendingCall)
	c.mu.Unlock()

	for _, p := range pending {
		select {
		case p.ch <- callResult{err: errors.New("mms: connection closed")}:
		default:
		}
	}
	_ = c.conn.SendMMS(EncodeConcludeRequest())
	return c.conn.Close()
}

func (c *Client) recvLoop() {
	for {
		pdu, err := c.conn.RecvMMS()
		if err != nil {
			c.handleDisconnect(err)
			return
		}
		el, _, decErr := ber.DecodeOne(pdu)
		if decErr != nil {
			continue
		}
		if el.Class != ber.ClassContext {
			continue
		}

		switch el.Tag {
		case 1: // Confirmed-ResponsePDU
			c.handleConfirmedResponse(el)
		case 2: // Confirmed-ErrorPDU
			c.handleConfirmedError(el)
		case 3: // Unconfirmed-PDU (InformationReport)
			ir, irErr := DecodeInformationReport(el)
			if irErr == nil {
				c.mu.Lock()
				cb := c.onReport
				c.mu.Unlock()
				if cb != nil {
					cb(ir)
				}
			}
		case 4: // RejectPDU
			c.handleReject(el)
		case 12: // Conclude-ResponsePDU
			c.handleDisconnect(errors.New("mms: peer concluded"))
			return
		}
	}
}

func (c *Client) handleDisconnect(err error) {
	c.mu.Lock()
	alreadyClosed := c.closed
	c.closed = true
	pending := c.pending
	c.pending = make(map[uint32]*pendingCall)
	onClose := c.onClose
	c.mu.Unlock()

	_ = c.conn.Close()
	for _, p := range pending {
		select {
		case p.ch <- callResult{err: fmt.Errorf("mms: connection lost: %w", err)}:
		default:
		}
	}
	if !alreadyClosed && onClose != nil {
		go onClose(err)
	}
}

func (c *Client) handleConfirmedResponse(el ber.Element) {
	kids, err := el.ParseChildren()
	if err != nil || len(kids) < 2 {
		return
	}
	invokeID := uint32(ber.DecodeUint(kids[0].Value))
	c.deliverPending(invokeID, callResult{svc: kids[1]})
}

func (c *Client) handleConfirmedError(el ber.Element) {
	kids, err := el.ParseChildren()
	if err != nil || len(kids) == 0 {
		return
	}
	var invokeID uint32
	errDetail := "confirmed-ErrorPDU"
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 0 {
			invokeID = uint32(ber.DecodeUint(k.Value))
		} else if k.Class == ber.ClassContext && k.Tag == 2 {
			errDetail = decodeServiceError(k)
		}
	}
	c.deliverPending(invokeID, callResult{err: fmt.Errorf("mms: %s", errDetail)})
}

func (c *Client) handleReject(el ber.Element) {
	kids, err := el.ParseChildren()
	if err != nil {
		return
	}
	var invokeID uint32
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 0 {
			invokeID = uint32(ber.DecodeUint(k.Value))
		}
	}
	if invokeID > 0 {
		c.deliverPending(invokeID, callResult{err: errors.New("mms: request rejected by server")})
	}
}

func (c *Client) deliverPending(invokeID uint32, res callResult) {
	c.mu.Lock()
	p := c.pending[invokeID]
	delete(c.pending, invokeID)
	c.mu.Unlock()
	if p != nil {
		select {
		case p.ch <- res:
		default:
		}
	}
}

func decodeServiceError(el ber.Element) string {
	kids, err := el.ParseChildren()
	if err != nil || len(kids) == 0 {
		return "service-error"
	}
	for _, k := range kids {
		if k.Class == ber.ClassContext && k.Tag == 0 { // errorClass CHOICE
			clsKids, _ := k.ParseChildren()
			if len(clsKids) > 0 {
				return fmt.Sprintf("service-error(class=%d,code=%d)", clsKids[0].Tag, ber.DecodeInt(clsKids[0].Value))
			}
		}
	}
	return "service-error"
}

func (c *Client) call(buildPDU func(invokeID uint32) ([]byte, error)) (ber.Element, error) {
	invokeID := atomic.AddUint32(&c.nextInvokeID, 1)
	pdu, err := buildPDU(invokeID)
	if err != nil {
		return ber.Element{}, err
	}

	p := &pendingCall{ch: make(chan callResult, 1)}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ber.Element{}, errors.New("mms: connection closed")
	}
	c.pending[invokeID] = p
	c.mu.Unlock()

	if err := c.conn.SendMMS(pdu); err != nil {
		c.mu.Lock()
		delete(c.pending, invokeID)
		c.mu.Unlock()
		return ber.Element{}, err
	}

	timer := time.NewTimer(c.requestTimeout)
	defer timer.Stop()

	select {
	case res := <-p.ch:
		return res.svc, res.err
	case <-timer.C:
		c.mu.Lock()
		delete(c.pending, invokeID)
		c.mu.Unlock()
		return ber.Element{}, fmt.Errorf("mms: request invokeID=%d timed out after %s", invokeID, c.requestTimeout)
	}
}

// ---------------- High-Level MMS Services ----------------

// GetNameList retrieves all identifiers of objectClass in VMD (domainScope=="") or Domain scope,
// automatically following moreFollows pagination until complete.
func (c *Client) GetNameList(objectClass int, domainScope string) ([]string, error) {
	var all []string
	continueAfter := ""
	for page := 0; page < 200; page++ {
		ca := continueAfter
		svc, err := c.call(func(invokeID uint32) ([]byte, error) {
			return EncodeGetNameListRequest(invokeID, objectClass, domainScope, ca), nil
		})
		if err != nil {
			return nil, err
		}
		names, more, err := DecodeGetNameListResponse(svc)
		if err != nil {
			return nil, err
		}
		all = append(all, names...)
		if !more || len(names) == 0 {
			break
		}
		last := names[len(names)-1]
		if last == continueAfter {
			break
		}
		continueAfter = last
	}
	return all, nil
}

// ReadVariables reads one or more MMS variables in a single confirmed Read request.
func (c *Client) ReadVariables(names []ObjectName) ([]Value, error) {
	svc, err := c.call(func(invokeID uint32) ([]byte, error) {
		return EncodeReadVariablesRequest(invokeID, names), nil
	})
	if err != nil {
		return nil, err
	}
	return DecodeReadResponse(svc)
}

// ReadVariableList reads all members of a NamedVariableList (IEC 61850 DataSet).
func (c *Client) ReadVariableList(listName ObjectName) ([]Value, error) {
	svc, err := c.call(func(invokeID uint32) ([]byte, error) {
		return EncodeReadVariableListRequest(invokeID, listName), nil
	})
	if err != nil {
		return nil, err
	}
	return DecodeReadResponse(svc)
}

// WriteVariables writes one or more MMS variables and returns per-variable DataAccessError codes (0=ok).
func (c *Client) WriteVariables(names []ObjectName, values []Value) ([]int, error) {
	svc, err := c.call(func(invokeID uint32) ([]byte, error) {
		return EncodeWriteVariablesRequest(invokeID, names, values)
	})
	if err != nil {
		return nil, err
	}
	return DecodeWriteResponse(svc)
}

// GetVariableAccessAttributes queries the MMS TypeSpecification of an object.
func (c *Client) GetVariableAccessAttributes(name ObjectName) (*TypeSpec, error) {
	svc, err := c.call(func(invokeID uint32) ([]byte, error) {
		return EncodeGetVariableAccessAttributesRequest(invokeID, name), nil
	})
	if err != nil {
		return nil, err
	}
	return DecodeGetVariableAccessAttributesResponse(svc)
}

// GetNamedVariableListAttributes queries the ordered member list of a NamedVariableList (DataSet).
func (c *Client) GetNamedVariableListAttributes(listName ObjectName) ([]ObjectName, bool, error) {
	svc, err := c.call(func(invokeID uint32) ([]byte, error) {
		return EncodeGetNamedVariableListAttributesRequest(invokeID, listName), nil
	})
	if err != nil {
		return nil, false, err
	}
	return DecodeGetNamedVariableListAttributesResponse(svc)
}
