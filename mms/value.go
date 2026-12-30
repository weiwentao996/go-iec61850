package mms

import (
	"fmt"

	"github.com/weiwentao996/go-iec61850/ber"
)

// MMS Value type constants.
const (
	TypeNil         = "nil"
	TypeArray       = "array"
	TypeStruct      = "struct"
	TypeBool        = "bool"
	TypeBitString   = "bitstring"
	TypeInt         = "int"
	TypeUint        = "uint"
	TypeFloat       = "float"
	TypeOctetString = "octetstring"
	TypeString      = "string"
	TypeUtcTime     = "utctime"
	TypeBinaryTime  = "binarytime"
	TypeError       = "error"
)

// Value represents an ISO 9506 MMS Data value or DataAccessError.
type Value struct {
	Type     string  `json:"type"`
	FloatVal float64 `json:"float_val,omitempty"`
	IntVal   int64   `json:"int_val,omitempty"`
	UintVal  uint64  `json:"uint_val,omitempty"`
	BoolVal  bool    `json:"bool_val,omitempty"`
	StrVal   string  `json:"str_val,omitempty"`
	BytesVal []byte  `json:"bytes_val,omitempty"` // raw bytes for octetstring or bitstring
	BitLen   int     `json:"bit_len,omitempty"`
	TimeMs   int64   `json:"time_ms,omitempty"`
	ErrCode  int     `json:"err_code,omitempty"`
	Elements []Value `json:"elements,omitempty"`
}

// GetBit returns bit index i (0 = MSB of byte 0, standard IEC 61850 ordering).
func (v Value) GetBit(idx int) bool {
	return ber.BitStringGetBit(v.BytesVal, v.BitLen, idx)
}

// NewBool creates a boolean MMS Value.
func NewBool(b bool) Value {
	return Value{Type: TypeBool, BoolVal: b}
}

// NewInt creates a signed integer MMS Value.
func NewInt(i int64) Value {
	return Value{Type: TypeInt, IntVal: i}
}

// NewUint creates an unsigned integer MMS Value.
func NewUint(u uint64) Value {
	return Value{Type: TypeUint, UintVal: u}
}

// NewFloat32 creates a 32-bit float MMS Value.
func NewFloat32(f float32) Value {
	return Value{Type: TypeFloat, FloatVal: float64(f)}
}

// NewVisibleString creates an MMS VisibleString Value.
func NewVisibleString(s string) Value {
	return Value{Type: TypeString, StrVal: s}
}

// NewOctetString creates an MMS OctetString Value.
func NewOctetString(b []byte) Value {
	cp := make([]byte, len(b))
	copy(cp, b)
	return Value{Type: TypeOctetString, BytesVal: cp}
}

// NewBitString creates a BitString MMS Value from MSB-first boolean flags.
func NewBitString(bits []bool) Value {
	byteLen := (len(bits) + 7) / 8
	buf := make([]byte, byteLen)
	for i, b := range bits {
		if b {
			buf[i/8] |= 1 << (7 - uint(i%8))
		}
	}
	return Value{
		Type:     TypeBitString,
		BytesVal: buf,
		BitLen:   len(bits),
		UintVal:  ber.BitStringAsUintLittle(buf, len(bits)),
	}
}

// NewUtcTime creates an 8-byte IEC 61850 UtcTime MMS Value.
func NewUtcTime(ms int64) Value {
	return Value{Type: TypeUtcTime, TimeMs: ms}
}

// NewStruct creates a composite MMS_STRUCTURE Value.
func NewStruct(elems ...Value) Value {
	return Value{Type: TypeStruct, Elements: elems}
}

// EncodeData encodes an MMS Data CHOICE element according to ISO 9506-2.
func EncodeData(v Value) ([]byte, error) {
	switch v.Type {
	case TypeArray:
		var buf []byte
		for _, e := range v.Elements {
			eb, err := EncodeData(e)
			if err != nil {
				return nil, err
			}
			buf = append(buf, eb...)
		}
		return ber.EncodeTLV(ber.ClassContext, true, 1, buf), nil
	case TypeStruct:
		var buf []byte
		for _, e := range v.Elements {
			eb, err := EncodeData(e)
			if err != nil {
				return nil, err
			}
			buf = append(buf, eb...)
		}
		return ber.EncodeTLV(ber.ClassContext, true, 2, buf), nil
	case TypeBool:
		return ber.EncodeContextPrimitive(3, ber.EncodeBoolBytes(v.BoolVal)), nil
	case TypeBitString:
		return ber.EncodeContextPrimitive(4, ber.EncodeBitStringBytes(v.BytesVal, v.BitLen)), nil
	case TypeInt:
		return ber.EncodeContextPrimitive(5, ber.EncodeIntBytes(v.IntVal)), nil
	case TypeUint:
		return ber.EncodeContextPrimitive(6, ber.EncodeUintBytes(v.UintVal)), nil
	case TypeFloat:
		return ber.EncodeContextPrimitive(7, ber.EncodeMMSFloat32Bytes(float32(v.FloatVal))), nil
	case TypeOctetString:
		return ber.EncodeContextPrimitive(9, v.BytesVal), nil
	case TypeString:
		return ber.EncodeContextPrimitive(10, []byte(v.StrVal)), nil
	case TypeUtcTime:
		return ber.EncodeContextPrimitive(17, ber.EncodeUtcTimeBytes(v.TimeMs, 0x0A)), nil
	default:
		return nil, fmt.Errorf("mms: cannot encode unsupported value type %q", v.Type)
	}
}

// DecodeAccessResult decodes an MMS AccessResult CHOICE element ([0] failure or [1..17] Data).
func DecodeAccessResult(el ber.Element) (Value, error) {
	if el.Class != ber.ClassContext {
		return Value{}, fmt.Errorf("mms: unexpected AccessResult class 0x%02x tag %d", el.Class, el.Tag)
	}
	if el.Tag == 0 {
		return Value{Type: TypeError, ErrCode: int(ber.DecodeInt(el.Value))}, nil
	}
	return DecodeData(el)
}

// DecodeData decodes an MMS Data CHOICE element ([1..17]).
func DecodeData(el ber.Element) (Value, error) {
	if el.Class != ber.ClassContext {
		return Value{}, fmt.Errorf("mms: unexpected Data class 0x%02x tag %d", el.Class, el.Tag)
	}
	switch el.Tag {
	case 1: // array
		kids, err := el.ParseChildren()
		if err != nil {
			return Value{}, err
		}
		elems := make([]Value, 0, len(kids))
		for _, k := range kids {
			dv, err := DecodeData(k)
			if err != nil {
				return Value{}, err
			}
			elems = append(elems, dv)
		}
		return Value{Type: TypeArray, Elements: elems}, nil
	case 2: // structure
		kids, err := el.ParseChildren()
		if err != nil {
			return Value{}, err
		}
		elems := make([]Value, 0, len(kids))
		for _, k := range kids {
			dv, err := DecodeData(k)
			if err != nil {
				return Value{}, err
			}
			elems = append(elems, dv)
		}
		return Value{Type: TypeStruct, Elements: elems}, nil
	case 3: // boolean
		return Value{Type: TypeBool, BoolVal: ber.DecodeBool(el.Value)}, nil
	case 4: // bit-string
		bits, bitLen, err := ber.DecodeBitString(el.Value)
		if err != nil {
			return Value{}, err
		}
		return Value{
			Type:     TypeBitString,
			BytesVal: bits,
			BitLen:   bitLen,
			UintVal:  ber.BitStringAsUintLittle(bits, bitLen),
		}, nil
	case 5: // integer
		return Value{Type: TypeInt, IntVal: ber.DecodeInt(el.Value)}, nil
	case 6: // unsigned
		return Value{Type: TypeUint, UintVal: ber.DecodeUint(el.Value)}, nil
	case 7: // floating-point
		fv, err := ber.DecodeMMSFloat(el.Value)
		if err != nil {
			return Value{}, err
		}
		return Value{Type: TypeFloat, FloatVal: fv}, nil
	case 9: // octet-string
		cp := make([]byte, len(el.Value))
		copy(cp, el.Value)
		return Value{Type: TypeOctetString, BytesVal: cp}, nil
	case 10, 11, 16: // visible-string, generalized-time, mMSString (UTF-8)
		return Value{Type: TypeString, StrVal: string(el.Value)}, nil
	case 12: // binary-time (TimeOfDay 4 or 6 bytes)
		return Value{Type: TypeUtcTime, TimeMs: ber.DecodeBinaryTimeMs(el.Value)}, nil
	case 13: // bcd
		return Value{Type: TypeInt, IntVal: ber.DecodeInt(el.Value)}, nil
	case 17: // utc-time (8 bytes)
		return Value{Type: TypeUtcTime, TimeMs: ber.DecodeUtcTimeMs(el.Value)}, nil
	default:
		cp := make([]byte, len(el.Value))
		copy(cp, el.Value)
		return Value{Type: TypeOctetString, BytesVal: cp}, nil
	}
}
