package iec61850

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/weiwentao996/go-iec61850/iso"
	"github.com/weiwentao996/go-iec61850/mms"
)

type reportSub struct {
	rcbRef string
	rptID  string
	cb     ReportCallback
}

type applErrorInfo struct {
	ctlObj   string
	errorVal int
	addCause int
	at       time.Time
}

// Client is a 100% pure-Go IEC 61850 MMS Client.
type Client struct {
	mmsClient   *mms.Client
	connected   int32 // atomic 0/1
	stateCb     StateCallback

	mu            sync.RWMutex
	closed        bool
	dirCache      map[string][]string       // ldDomain -> sorted MMS variable names
	reportSubs    map[string]*reportSub     // rcbRef -> subscription
	segBuffers    map[string]*ReportEvent   // rptID -> in-progress segmented report
	lastApplError *applErrorInfo
	reportQueue   chan func()
	stopCh        chan struct{}
}

// Dial opens a pure-Go IEC 61850 MMS connection to the target IED.
func Dial(cfg ConnectConfig, stateCb StateCallback) (*Client, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("iec61850: host is required")
	}
	port := cfg.Port
	if port <= 0 {
		port = 102
	}
	connTimeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	if connTimeout <= 0 {
		connTimeout = 5 * time.Second
	}
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	if reqTimeout <= 0 {
		reqTimeout = 5 * time.Second
	}

	if stateCb != nil {
		stateCb(false, StateConnecting)
	}

	c := &Client{
		stateCb:     stateCb,
		dirCache:    make(map[string][]string),
		reportSubs:  make(map[string]*reportSub),
		segBuffers:  make(map[string]*ReportEvent),
		reportQueue: make(chan func(), 512),
		stopCh:      make(chan struct{}),
	}

	params := iso.Params{
		Host:              strings.TrimSpace(cfg.Host),
		Port:              port,
		ConnectTimeout:    connTimeout,
		RemoteAPTitle:     strings.TrimSpace(cfg.APTitle),
		RemoteAEQualifier: cfg.AEQualifier,
		RemotePSEL:        parseHexSelector(cfg.PSEL),
		RemoteSSEL:        parseHexSelector(cfg.SSEL),
		RemoteTSEL:        parseHexSelector(cfg.TSEL),
		PacketHook:        cfg.PacketHook,
	}

	mc, err := mms.Dial(params, reqTimeout, c.handleInfoReport, func(closeErr error) {
		atomic.StoreInt32(&c.connected, 0)
		if c.stateCb != nil {
			c.stateCb(false, StateClosed)
		}
	})
	if err != nil {
		if stateCb != nil {
			stateCb(false, StateClosed)
		}
		return nil, fmt.Errorf("iec61850: connect %s:%d failed: %w", cfg.Host, port, err)
	}

	c.mmsClient = mc
	atomic.StoreInt32(&c.connected, 1)
	go c.dispatchLoop()

	if stateCb != nil {
		stateCb(true, StateConnected)
	}
	return c, nil
}

func (c *Client) dispatchLoop() {
	for {
		select {
		case <-c.stopCh:
			return
		case fn := <-c.reportQueue:
			if fn != nil {
				fn()
			}
		}
	}
}

// IsConnected returns true while the MMS connection is active.
func (c *Client) IsConnected() bool {
	return atomic.LoadInt32(&c.connected) == 1 && c.mmsClient != nil && !c.mmsClient.IsClosed()
}

// Close terminates the MMS connection cleanly.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	atomic.StoreInt32(&c.connected, 0)
	c.reportSubs = make(map[string]*reportSub)
	close(c.stopCh)
	mc := c.mmsClient
	c.mu.Unlock()

	if mc != nil {
		_ = mc.Close()
	}
}

// ReadObject reads any DO or DA with the specified FunctionalConstraint (MX, ST, SG, SE, DC, CF, SP...).
func (c *Client) ReadObject(objRef, fc string) (Value, error) {
	if !c.IsConnected() {
		return Value{}, errors.New("iec61850: not connected")
	}
	name, err := toMMSObjectName(objRef, fc)
	if err != nil {
		return Value{}, err
	}
	vals, err := c.mmsClient.ReadVariables([]mms.ObjectName{name})
	if err != nil {
		return Value{}, fmt.Errorf("ReadObject(%s[%s]): %w", objRef, fc, err)
	}
	if len(vals) == 0 {
		return Value{}, fmt.Errorf("ReadObject(%s[%s]): empty response", objRef, fc)
	}
	if vals[0].Type == mms.TypeError {
		return fromMMSValue(vals[0]), fmt.Errorf("ReadObject(%s[%s]): DataAccessError(%d)", objRef, fc, vals[0].ErrCode)
	}
	return fromMMSValue(vals[0]), nil
}

// ReadDataSetValues reads all members of a DataSet in one MMS Read request.
func (c *Client) ReadDataSetValues(dsRef string) ([]Value, error) {
	if !c.IsConnected() {
		return nil, errors.New("iec61850: not connected")
	}
	listName, err := toMMSDataSetName(dsRef)
	if err != nil {
		return nil, err
	}
	vals, err := c.mmsClient.ReadVariableList(listName)
	if err != nil {
		return nil, fmt.Errorf("ReadDataSetValues(%s): %w", dsRef, err)
	}
	out := make([]Value, len(vals))
	for i, mv := range vals {
		out[i] = fromMMSValue(mv)
	}
	return out, nil
}

// WriteValue writes a primitive Go value to a DataAttribute with the specified FC and MMS type.
func (c *Client) WriteValue(objRef, fc, mmsType string, val interface{}) error {
	if !c.IsConnected() {
		return errors.New("iec61850: not connected")
	}
	name, err := toMMSObjectName(objRef, fc)
	if err != nil {
		return err
	}
	mv, err := encodePrimitiveValue(mmsType, val)
	if err != nil {
		return fmt.Errorf("encode %s (%s): %w", objRef, mmsType, err)
	}
	codes, err := c.mmsClient.WriteVariables([]mms.ObjectName{name}, []mms.Value{mv})
	if err != nil {
		return fmt.Errorf("WriteValue(%s[%s]): %w", objRef, fc, err)
	}
	if len(codes) > 0 && codes[0] != 0 {
		return fmt.Errorf("WriteValue(%s[%s]): DataAccessError(%d)", objRef, fc, codes[0])
	}
	return nil
}

// ---------------- Reference Conversion Helpers ----------------

// toMMSObjectName converts "CN_PAS6567MONT/SIML1.H2ppm.mag.f" + "MX" -> Domain="CN_PAS6567MONT", Item="SIML1$MX$H2ppm$mag$f".
// If objRef already contains "$FC$" (e.g. "CN_PAS6567MONT/LLN0$RP$urcbMeasure01"), it preserves it.
func toMMSObjectName(objRef, fc string) (mms.ObjectName, error) {
	ref := strings.TrimSpace(objRef)
	slash := strings.Index(ref, "/")
	if slash <= 0 || slash >= len(ref)-1 {
		return mms.ObjectName{}, fmt.Errorf("iec61850: invalid object reference %q", objRef)
	}
	domain := ref[:slash]
	rest := ref[slash+1:]

	// Strip optional [FC] suffix.
	if lb := strings.LastIndex(rest, "["); lb > 0 && strings.HasSuffix(rest, "]") {
		if fc == "" {
			fc = rest[lb+1 : len(rest)-1]
		}
		rest = rest[:lb]
	}

	if strings.Contains(rest, "$") {
		return mms.DomainObject(domain, rest), nil
	}

	parts := strings.Split(rest, ".")
	if len(parts) < 2 {
		return mms.ObjectName{}, fmt.Errorf("iec61850: object reference missing DO: %q", objRef)
	}
	// Handle RCB references that already embed ".RP." or ".BR." (e.g. "LLN0.RP.urcbMeasure01").
	if len(parts) >= 3 && isFCName(parts[1]) {
		return mms.DomainObject(domain, strings.Join(parts, "$")), nil
	}

	fcUpper := strings.ToUpper(strings.TrimSpace(fc))
	if fcUpper == "" {
		return mms.ObjectName{}, fmt.Errorf("iec61850: FC is required for %q", objRef)
	}
	item := parts[0] + "$" + fcUpper + "$" + strings.Join(parts[1:], "$")
	return mms.DomainObject(domain, item), nil
}

// toMMSDataSetName converts "CN_PAS6567MONT/LLN0.dsMeasure" -> Domain="CN_PAS6567MONT", Item="LLN0$dsMeasure".
func toMMSDataSetName(dsRef string) (mms.ObjectName, error) {
	ref := strings.TrimSpace(dsRef)
	slash := strings.Index(ref, "/")
	if slash <= 0 || slash >= len(ref)-1 {
		return mms.ObjectName{}, fmt.Errorf("iec61850: invalid dataset reference %q", dsRef)
	}
	domain := ref[:slash]
	rest := strings.ReplaceAll(ref[slash+1:], ".", "$")
	return mms.DomainObject(domain, rest), nil
}

func isFCName(s string) bool {
	switch strings.ToUpper(s) {
	case "ST", "MX", "SP", "SV", "CF", "DC", "SG", "SE", "SR", "OR", "BL", "EX", "CO", "US", "MS", "RP", "BR", "LG", "GO":
		return true
	default:
		return false
	}
}

func encodePrimitiveValue(mmsType string, val interface{}) (mms.Value, error) {
	switch strings.ToLower(strings.TrimSpace(mmsType)) {
	case "bool", "boolean":
		b, err := toBool(val)
		if err != nil {
			return mms.Value{}, err
		}
		return mms.NewBool(b), nil
	case "int", "int32", "integer":
		iv, err := toInt64(val)
		if err != nil {
			return mms.Value{}, err
		}
		return mms.NewInt(iv), nil
	case "uint", "uint32", "unsigned":
		iv, err := toInt64(val)
		if err != nil {
			return mms.Value{}, err
		}
		if iv < 0 {
			iv = 0
		}
		return mms.NewUint(uint64(iv)), nil
	case "float", "float32":
		fv, err := toFloat64(val)
		if err != nil {
			return mms.Value{}, err
		}
		return mms.NewFloat32(float32(fv)), nil
	case "string":
		return mms.NewVisibleString(fmt.Sprintf("%v", val)), nil
	default:
		return mms.Value{}, fmt.Errorf("unsupported mmsType %q", mmsType)
	}
}

func parseHexSelector(s string) []byte {
	clean := strings.ReplaceAll(strings.TrimSpace(s), " ", "")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	if clean == "" {
		return nil
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil
	}
	return b
}

func toBool(v interface{}) (bool, error) {
	switch x := v.(type) {
	case bool:
		return x, nil
	case int:
		return x != 0, nil
	case int64:
		return x != 0, nil
	case float64:
		return x != 0, nil
	case string:
		return strconv.ParseBool(strings.TrimSpace(x))
	default:
		return false, fmt.Errorf("cannot convert %T to bool", v)
	}
}

func toInt64(v interface{}) (int64, error) {
	switch x := v.(type) {
	case int:
		return int64(x), nil
	case int32:
		return int64(x), nil
	case int64:
		return x, nil
	case uint32:
		return int64(x), nil
	case float64:
		return int64(x), nil
	case float32:
		return int64(x), nil
	case string:
		return strconv.ParseInt(strings.TrimSpace(x), 10, 64)
	default:
		return 0, fmt.Errorf("cannot convert %T to int64", v)
	}
}

func toFloat64(v interface{}) (float64, error) {
	switch x := v.(type) {
	case float64:
		return x, nil
	case float32:
		return float64(x), nil
	case int:
		return float64(x), nil
	case int64:
		return float64(x), nil
	case string:
		return strconv.ParseFloat(strings.TrimSpace(x), 64)
	default:
		return 0, fmt.Errorf("cannot convert %T to float64", v)
	}
}
