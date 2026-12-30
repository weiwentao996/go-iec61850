package iec61850

import (
	"fmt"
	"strings"

	"github.com/weiwentao996/go-iec61850/mms"
)

// ConnectConfig defines MMS client connection parameters.
type ConnectConfig struct {
	Host             string                    `json:"host"`
	Port             int                       `json:"port"`
	ConnectTimeoutMs int                       `json:"connect_timeout_ms"`
	RequestTimeoutMs int                       `json:"request_timeout_ms"`
	APTitle          string                    `json:"ap_title,omitempty"`
	AEQualifier      int                       `json:"ae_qualifier,omitempty"`
	PSEL             string                    `json:"psel,omitempty"`
	SSEL             string                    `json:"ssel,omitempty"`
	TSEL             string                    `json:"tsel,omitempty"`
	PacketHook       func(dir string, b []byte) `json:"-"`
}

// Connection state constants.
const (
	StateClosed     = 0
	StateConnecting = 1
	StateConnected  = 2
	StateClosing    = 3
)

// ACSI class constants for GetLogicalNodeDirectory.
const (
	ACSIClassDataObject = 0
	ACSIClassDataSet    = 1
	ACSIClassBRCB       = 2
	ACSIClassURCB       = 3
	ACSIClassLCB        = 4
	ACSIClassLog        = 5
	ACSIClassSGCB       = 6
)

// Trigger option, report option, and inclusion reason bitmasks.
const (
	TrgOptDataChanged    = 1
	TrgOptQualityChanged = 2
	TrgOptDataUpdate     = 4
	TrgOptIntegrity      = 8
	TrgOptGI             = 16

	RptOptSeqNum        = 1
	RptOptTimeStamp     = 2
	RptOptReasonForIncl = 4
	RptOptDataSet       = 8
	RptOptDataRef       = 16
	RptOptBufOvfl       = 32
	RptOptEntryID       = 64
	RptOptConfRev       = 128

	ReasonDataChange    = 1
	ReasonQualityChange = 2
	ReasonDataUpdate    = 4
	ReasonIntegrity     = 8
	ReasonGI            = 16
	ReasonUnknown       = 32
)

// Control model values (IEC 61850-7-2).
const (
	ControlModelStatusOnly     = 0
	ControlModelDirectNormal   = 1
	ControlModelSBONormal      = 2
	ControlModelDirectEnhanced = 3
	ControlModelSBOEnhanced    = 4
)

// QualityInfo is a decoded IEC 61850 13-bit Quality bitstring.
type QualityInfo struct {
	Raw          uint16   `json:"raw"`
	Validity     string   `json:"validity"` // good, invalid, reserved, questionable
	Invalid      bool     `json:"invalid"`
	Questionable bool     `json:"questionable"`
	Test         bool     `json:"test"`
	Overflow     bool     `json:"overflow"`
	OutOfRange   bool     `json:"out_of_range"`
	Failure      bool     `json:"failure"`
	OldData      bool     `json:"old_data"`
	Substituted  bool     `json:"substituted"`
	Flags        []string `json:"flags,omitempty"`
}

// DecodeQuality decodes an IEC 61850 Quality uint16 bitmask (bit 0..1 = Validity, bit 11 = Test, etc.).
func DecodeQuality(raw uint16) QualityInfo {
	q := QualityInfo{Raw: raw}
	switch raw & 0x03 {
	case 0:
		q.Validity = "good"
	case 1:
		q.Validity = "reserved"
		q.Flags = append(q.Flags, "reserved")
	case 2:
		q.Validity = "invalid"
		q.Invalid = true
		q.Flags = append(q.Flags, "invalid")
	case 3:
		q.Validity = "questionable"
		q.Questionable = true
		q.Flags = append(q.Flags, "questionable")
	}
	if raw&4 != 0 {
		q.Overflow = true
		q.Flags = append(q.Flags, "overflow")
	}
	if raw&8 != 0 {
		q.OutOfRange = true
		q.Flags = append(q.Flags, "out_of_range")
	}
	if raw&16 != 0 {
		q.Flags = append(q.Flags, "bad_reference")
	}
	if raw&32 != 0 {
		q.Flags = append(q.Flags, "oscillatory")
	}
	if raw&64 != 0 {
		q.Failure = true
		q.Flags = append(q.Flags, "failure")
	}
	if raw&128 != 0 {
		q.OldData = true
		q.Flags = append(q.Flags, "old_data")
	}
	if raw&256 != 0 {
		q.Flags = append(q.Flags, "inconsistent")
	}
	if raw&512 != 0 {
		q.Flags = append(q.Flags, "inaccurate")
	}
	if raw&1024 != 0 {
		q.Substituted = true
		q.Flags = append(q.Flags, "substituted")
	}
	if raw&2048 != 0 {
		q.Test = true
		q.Flags = append(q.Flags, "test")
	}
	if raw&4096 != 0 {
		q.Flags = append(q.Flags, "operator_blocked")
	}
	if raw&8192 != 0 {
		q.Flags = append(q.Flags, "derived")
	}
	return q
}

// Value represents a decoded IEC 61850 / MMS data value.
type Value struct {
	Type     string  `json:"type"`
	FloatVal float64 `json:"float_val,omitempty"`
	IntVal   int64   `json:"int_val,omitempty"`
	UintVal  uint64  `json:"uint_val,omitempty"`
	BoolVal  bool    `json:"bool_val,omitempty"`
	StrVal   string  `json:"str_val,omitempty"`
	BytesVal []byte  `json:"bytes_val,omitempty"`
	BitLen   int     `json:"bit_len,omitempty"`
	TimeMs   int64   `json:"time_ms,omitempty"`
	ErrCode  int     `json:"err_code,omitempty"`
	Elements []Value `json:"elements,omitempty"`
}

func fromMMSValue(mv mms.Value) Value {
	v := Value{
		Type:     mv.Type,
		FloatVal: mv.FloatVal,
		IntVal:   mv.IntVal,
		UintVal:  mv.UintVal,
		BoolVal:  mv.BoolVal,
		StrVal:   mv.StrVal,
		BytesVal: mv.BytesVal,
		BitLen:   mv.BitLen,
		TimeMs:   mv.TimeMs,
		ErrCode:  mv.ErrCode,
	}
	if len(mv.Elements) > 0 {
		v.Elements = make([]Value, len(mv.Elements))
		for i, e := range mv.Elements {
			v.Elements[i] = fromMMSValue(e)
		}
	}
	return v
}

// Primitive extracts a Go scalar if Value is primitive (or unwraps a 1-element struct like {f} / {i}).
func (v Value) Primitive() (interface{}, string, bool) {
	switch v.Type {
	case "float":
		return v.FloatVal, "float", true
	case "int":
		return v.IntVal, "int", true
	case "uint":
		return v.UintVal, "uint", true
	case "bool":
		return v.BoolVal, "bool", true
	case "string":
		return v.StrVal, "string", true
	case "utctime":
		return v.TimeMs, "utctime", true
	case "struct":
		if len(v.Elements) == 1 {
			return v.Elements[0].Primitive()
		}
	}
	return nil, v.Type, false
}

// ExtractedDO holds unpacked fields from a DO-level MMS_STRUCTURE (such as MV {mag:{f/i}, q, t}
// or SPS/INS {stVal, q, t}).
type ExtractedDO struct {
	Value       interface{} `json:"value"`
	ValueType   string      `json:"value_type"`
	HasQuality  bool        `json:"has_quality"`
	Quality     QualityInfo `json:"quality"`
	HasTime     bool        `json:"has_time"`
	TimestampMs int64       `json:"timestamp_ms,omitempty"`
}

// ExtractDOValue unpacks either a scalar DA value or a composite DO structure into primary value, quality, and timestamp.
func (v Value) ExtractDOValue() ExtractedDO {
	if prim, typ, ok := v.Primitive(); ok {
		return ExtractedDO{Value: prim, ValueType: typ}
	}
	var out ExtractedDO
	if v.Type != "struct" {
		return out
	}
	for _, elem := range v.Elements {
		switch elem.Type {
		case "bitstring":
			if !out.HasQuality && elem.BitLen >= 2 && elem.BitLen <= 16 {
				out.HasQuality = true
				out.Quality = DecodeQuality(uint16(elem.UintVal))
				continue
			}
		case "utctime":
			if !out.HasTime {
				out.HasTime = true
				out.TimestampMs = elem.TimeMs
				continue
			}
		}
		if out.Value == nil {
			if prim, typ, ok := elem.Primitive(); ok {
				out.Value = prim
				out.ValueType = typ
			}
		}
	}
	return out
}

func (v Value) String() string {
	switch v.Type {
	case "float":
		return fmt.Sprintf("%g", v.FloatVal)
	case "int":
		return fmt.Sprintf("%d", v.IntVal)
	case "uint":
		return fmt.Sprintf("%d", v.UintVal)
	case "bool":
		return fmt.Sprintf("%t", v.BoolVal)
	case "string":
		return v.StrVal
	case "bitstring":
		return fmt.Sprintf("bits(%d)=0x%x", v.BitLen, v.UintVal)
	case "utctime":
		return fmt.Sprintf("utc(%dms)", v.TimeMs)
	case "struct":
		parts := make([]string, len(v.Elements))
		for i, e := range v.Elements {
			parts[i] = e.String()
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case "array":
		parts := make([]string, len(v.Elements))
		for i, e := range v.Elements {
			parts[i] = e.String()
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case "error":
		return fmt.Sprintf("DataAccessError(%d)", v.ErrCode)
	default:
		return v.Type
	}
}

// RCBInfo represents the live attributes of a Report Control Block.
type RCBInfo struct {
	Ref        string `json:"ref"`
	IsBuffered bool   `json:"is_buffered"`
	RptID      string `json:"rpt_id"`
	RptEna     bool   `json:"rpt_ena"`
	Resv       bool   `json:"resv"`
	DataSetRef string `json:"dataset_ref"`
	ConfRev    uint32 `json:"conf_rev"`
	OptFlds    int    `json:"opt_flds"`
	BufTm      uint32 `json:"buf_tm"`
	SqNum      uint16 `json:"sq_num"`
	TrgOps     int    `json:"trg_ops"`
	IntgPd     uint32 `json:"intg_pd"`
	EntryID    []byte `json:"entry_id,omitempty"`
}

// RCBEnableOptions controls how EnableRCB configures and enables a report control block.
type RCBEnableOptions struct {
	Buffered     bool   `json:"buffered"`
	DataSetRef   string `json:"dataset_ref,omitempty"`
	RptID        string `json:"rpt_id,omitempty"`
	TrgOps       int    `json:"trg_ops,omitempty"`
	OptFlds      int    `json:"opt_flds,omitempty"`
	IntgPd       uint32 `json:"intg_pd,omitempty"`
	BufTm        uint32 `json:"buf_tm,omitempty"`
	EntryID      []byte `json:"entry_id,omitempty"`
	PurgeBuf     bool   `json:"purge_buf,omitempty"`
	TriggerGI    bool   `json:"trigger_gi,omitempty"`
	ForceDataRef bool   `json:"force_data_ref,omitempty"`
}

// ReportEvent is a decoded incoming IEC 61850 report.
type ReportEvent struct {
	RCBRef       string       `json:"rcb_ref"`
	RptID        string       `json:"rpt_id"`
	DataSetRef   string       `json:"dataset_ref"`
	HasSeqNum    bool         `json:"has_seq_num"`
	SeqNum       uint16       `json:"seq_num"`
	HasTimestamp bool         `json:"has_timestamp"`
	TimestampMs  int64        `json:"timestamp_ms"`
	HasConfRev   bool         `json:"has_conf_rev"`
	ConfRev      uint32       `json:"conf_rev"`
	HasBufOvfl   bool         `json:"has_buf_ovfl"`
	BufOvfl      bool         `json:"buf_ovfl"`
	EntryID      []byte       `json:"entry_id,omitempty"`
	Items        []ReportItem `json:"items"`
}

// ReportItem is a single included member in a ReportEvent.
type ReportItem struct {
	Index       int      `json:"index"`
	DataRef     string   `json:"data_ref,omitempty"`
	FC          string   `json:"fc,omitempty"`
	Reason      int      `json:"reason"`
	ReasonNames []string `json:"reason_names,omitempty"`
	Value       Value    `json:"value"`
}

// SGCBInfo holds Setting Group Control Block status.
type SGCBInfo struct {
	ActSG   uint32 `json:"act_sg"`
	NumOfSG uint32 `json:"num_of_sg"`
	EditSG  uint32 `json:"edit_sg"`
}

// SettingWriteItem describes a single SE setting attribute to write within an SGCB edit transaction.
type SettingWriteItem struct {
	ObjectRef string      `json:"object_ref"`
	MmsType   string      `json:"mms_type"`
	Value     interface{} `json:"value"`
}

// ControlResult captures the outcome of a Control operation.
type ControlResult struct {
	Success      bool   `json:"success"`
	ControlModel int    `json:"control_model"`
	LastError    int    `json:"last_error"`
	LastErrorStr string `json:"last_error_str,omitempty"`
	ApplError    int    `json:"appl_error"`
	AddCause     int    `json:"add_cause"`
}

type StateCallback func(connected bool, state int)
type ReportCallback func(ev ReportEvent)

// DecodeReasons converts a reason bitmask into readable names.
func DecodeReasons(mask int) []string {
	var out []string
	if mask&ReasonDataChange != 0 {
		out = append(out, "dchg")
	}
	if mask&ReasonQualityChange != 0 {
		out = append(out, "qchg")
	}
	if mask&ReasonDataUpdate != 0 {
		out = append(out, "dupd")
	}
	if mask&ReasonIntegrity != 0 {
		out = append(out, "period")
	}
	if mask&ReasonGI != 0 {
		out = append(out, "gi")
	}
	if len(out) == 0 && mask != 0 {
		out = append(out, "unknown")
	}
	return out
}

// NormalizeMMSRef normalizes "$FC$" or "[FC]" references into standard IEC 61850 dot notation.
func NormalizeMMSRef(raw string) (objectRef string, fc string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if lb := strings.LastIndex(s, "["); lb > 0 && strings.HasSuffix(s, "]") {
		fc = s[lb+1 : len(s)-1]
		s = s[:lb]
	}
	if slash := strings.Index(s, "/"); slash > 0 {
		domain := s[:slash]
		rest := s[slash+1:]
		if strings.Contains(rest, "$") {
			parts := strings.Split(rest, "$")
			if len(parts) >= 3 {
				if fc == "" {
					fc = parts[1]
				}
				return domain + "/" + parts[0] + "." + strings.Join(parts[2:], "."), fc
			}
		}
	}
	return s, fc
}
