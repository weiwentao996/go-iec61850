package ber

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ASN.1 Tag classes (top 2 bits of identifier octet).
const (
	ClassUniversal   byte = 0x00
	ClassApplication byte = 0x40
	ClassContext     byte = 0x80
	ClassPrivate     byte = 0xC0

	FlagConstructed byte = 0x20
)

// Common Universal tags.
const (
	TagBoolean       uint32 = 1
	TagInteger       uint32 = 2
	TagBitString     uint32 = 3
	TagOctetString   uint32 = 4
	TagNull          uint32 = 5
	TagOID           uint32 = 6
	TagObjectDesc    uint32 = 7
	TagExternal      uint32 = 8
	TagUTF8String    uint32 = 12
	TagSequence      uint32 = 16
	TagSet           uint32 = 17
	TagVisibleString uint32 = 26
)

// Element represents a decoded ASN.1 BER TLV element.
type Element struct {
	Class       byte
	Constructed bool
	Tag         uint32
	RawTag      byte   // first identifier octet
	Value       []byte // content octets (without EOC if indefinite)
	Children    []Element
}

// MakeTag constructs a single-byte tag when tag < 31.
func MakeTag(class byte, constructed bool, tag uint32) byte {
	b := class | byte(tag&0x1F)
	if constructed {
		b |= FlagConstructed
	}
	return b
}

// AppendTag appends a BER identifier (short or high-tag-number form).
func AppendTag(dst []byte, class byte, constructed bool, tag uint32) []byte {
	prefix := class
	if constructed {
		prefix |= FlagConstructed
	}
	if tag < 31 {
		return append(dst, prefix|byte(tag))
	}
	dst = append(dst, prefix|0x1F)
	// Base-128 big-endian encoding with MSB=1 on all but last octet.
	var tmp [5]byte
	n := 0
	for t := tag; t > 0; t >>= 7 {
		tmp[n] = byte(t & 0x7F)
		n++
	}
	for i := n - 1; i >= 0; i-- {
		b := tmp[i]
		if i > 0 {
			b |= 0x80
		}
		dst = append(dst, b)
	}
	return dst
}

// AppendLength appends definite-form BER length octets.
func AppendLength(dst []byte, length int) []byte {
	if length < 128 {
		return append(dst, byte(length))
	}
	if length <= 0xFF {
		return append(dst, 0x81, byte(length))
	}
	if length <= 0xFFFF {
		return append(dst, 0x82, byte(length>>8), byte(length))
	}
	if length <= 0xFFFFFF {
		return append(dst, 0x83, byte(length>>16), byte(length>>8), byte(length))
	}
	return append(dst, 0x84, byte(length>>24), byte(length>>16), byte(length>>8), byte(length))
}

// EncodeTLV encodes a single TLV with definite length.
func EncodeTLV(class byte, constructed bool, tag uint32, value []byte) []byte {
	out := make([]byte, 0, len(value)+8)
	out = AppendTag(out, class, constructed, tag)
	out = AppendLength(out, len(value))
	out = append(out, value...)
	return out
}

// EncodeRawTLV encodes a single-byte tag + definite length + value.
func EncodeRawTLV(rawTag byte, value []byte) []byte {
	out := make([]byte, 0, len(value)+6)
	out = append(out, rawTag)
	out = AppendLength(out, len(value))
	out = append(out, value...)
	return out
}

// EncodeSequence wraps concatenated child bytes in a Universal SEQUENCE (0x30).
func EncodeSequence(children ...[]byte) []byte {
	total := 0
	for _, c := range children {
		total += len(c)
	}
	val := make([]byte, 0, total)
	for _, c := range children {
		val = append(val, c...)
	}
	return EncodeRawTLV(0x30, val)
}

// EncodeContext wraps concatenated child bytes in a Context-Specific Constructed tag [tag].
func EncodeContext(tag uint32, children ...[]byte) []byte {
	total := 0
	for _, c := range children {
		total += len(c)
	}
	val := make([]byte, 0, total)
	for _, c := range children {
		val = append(val, c...)
	}
	return EncodeTLV(ClassContext, true, tag, val)
}

// EncodeContextPrimitive encodes a Context-Specific Primitive tag [tag].
func EncodeContextPrimitive(tag uint32, value []byte) []byte {
	return EncodeTLV(ClassContext, false, tag, value)
}

// ---------------- Primitive Encoders ----------------

func EncodeBoolBytes(v bool) []byte {
	if v {
		return []byte{0xFF}
	}
	return []byte{0x00}
}

// EncodeIntBytes encodes a signed integer in minimal BER two's-complement form.
func EncodeIntBytes(v int64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	start := 0
	for start < 7 {
		if (buf[start] == 0x00 && buf[start+1]&0x80 == 0) ||
			(buf[start] == 0xFF && buf[start+1]&0x80 != 0) {
			start++
		} else {
			break
		}
	}
	out := make([]byte, 8-start)
	copy(out, buf[start:])
	return out
}

// EncodeUintBytes encodes an unsigned integer in minimal BER two's-complement positive form.
func EncodeUintBytes(v uint64) []byte {
	if v == 0 {
		return []byte{0x00}
	}
	var buf [9]byte
	binary.BigEndian.PutUint64(buf[1:], v)
	start := 1
	for start < 8 && buf[start] == 0x00 {
		start++
	}
	if buf[start]&0x80 != 0 {
		start--
	}
	out := make([]byte, 9-start)
	copy(out, buf[start:])
	return out
}

// EncodeBitStringBytes encodes bitCount bits from data (MSB-first, standard BER BIT STRING).
// The first output byte is the number of unused trailing bits (0..7).
func EncodeBitStringBytes(data []byte, bitCount int) []byte {
	if bitCount <= 0 {
		return []byte{0x00}
	}
	byteLen := (bitCount + 7) / 8
	unused := byte(byteLen*8 - bitCount)
	out := make([]byte, 1+byteLen)
	out[0] = unused
	copy(out[1:], data)
	if unused > 0 {
		mask := byte(0xFF) << unused
		out[byteLen] &= mask
	}
	return out
}

// EncodeBitStringFromMask encodes bitCount bits where bit 0 is the MSB of byte 0
// (IEC 61850 bit ordering used by OptFlds, TrgOps, Quality, Check).
func EncodeBitStringFromBits(bits []bool) []byte {
	if len(bits) == 0 {
		return []byte{0x00}
	}
	byteLen := (len(bits) + 7) / 8
	buf := make([]byte, byteLen)
	for i, b := range bits {
		if b {
			buf[i/8] |= 1 << (7 - uint(i%8))
		}
	}
	return EncodeBitStringBytes(buf, len(bits))
}

// EncodeMMSFloat32Bytes encodes an MMS floating-point value (exponent-width 0x08 + 4-byte IEEE-754 BE).
func EncodeMMSFloat32Bytes(v float32) []byte {
	var out [5]byte
	out[0] = 0x08
	binary.BigEndian.PutUint32(out[1:], math.Float32bits(v))
	return out[:]
}

// EncodeMMSFloat64Bytes encodes a 64-bit MMS floating-point value (exponent-width 0x0B + 8-byte IEEE-754 BE).
func EncodeMMSFloat64Bytes(v float64) []byte {
	var out [9]byte
	out[0] = 0x0B
	binary.BigEndian.PutUint64(out[1:], math.Float64bits(v))
	return out[:]
}

// EncodeUtcTimeBytes encodes Unix milliseconds into an 8-byte IEC 61850 UTC Time value.
func EncodeUtcTimeBytes(ms int64, timeQuality byte) []byte {
	var out [8]byte
	if ms < 0 {
		ms = 0
	}
	sec := uint32(ms / 1000)
	remMs := uint64(ms % 1000)
	// 24-bit binary fraction of a second: round(remMs * 2^24 / 1000).
	frac := uint32((remMs * (1 << 24)) / 1000)
	binary.BigEndian.PutUint32(out[0:4], sec)
	out[4] = byte(frac >> 16)
	out[5] = byte(frac >> 8)
	out[6] = byte(frac)
	out[7] = timeQuality
	return out[:]
}

// EncodeOIDBytes encodes a dotted or comma-separated OID string (e.g. "1.3.9999.33" or "1,3,9999,33").
func EncodeOIDBytes(oidStr string) ([]byte, error) {
	s := strings.ReplaceAll(strings.TrimSpace(oidStr), ",", ".")
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("ber: invalid OID %q", oidStr)
	}
	arcs := make([]uint32, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(strings.TrimSpace(p), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("ber: invalid OID arc %q: %w", p, err)
		}
		arcs[i] = uint32(v)
	}
	if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
		return nil, fmt.Errorf("ber: invalid OID prefix %d.%d", arcs[0], arcs[1])
	}
	out := []byte{byte(arcs[0]*40 + arcs[1])}
	for _, arc := range arcs[2:] {
		if arc < 128 {
			out = append(out, byte(arc))
			continue
		}
		var tmp [5]byte
		n := 0
		for v := arc; v > 0; v >>= 7 {
			tmp[n] = byte(v & 0x7F)
			n++
		}
		for i := n - 1; i >= 0; i-- {
			b := tmp[i]
			if i > 0 {
				b |= 0x80
			}
			out = append(out, b)
		}
	}
	return out, nil
}

// ---------------- Decoders ----------------

// DecodeOne decodes one BER element starting at data[0], returning the element and bytes consumed.
// Supports both definite length and indefinite length (0x80 ... 0x00 0x00).
func DecodeOne(data []byte) (Element, int, error) {
	if len(data) < 2 {
		return Element{}, 0, errors.New("ber: truncated TLV header")
	}
	pos := 0
	first := data[pos]
	pos++

	class := first & 0xC0
	constructed := (first & FlagConstructed) != 0
	tag := uint32(first & 0x1F)
	if tag == 0x1F {
		tag = 0
		for {
			if pos >= len(data) {
				return Element{}, 0, errors.New("ber: truncated high tag number")
			}
			b := data[pos]
			pos++
			tag = (tag << 7) | uint32(b&0x7F)
			if b&0x80 == 0 {
				break
			}
		}
	}

	if pos >= len(data) {
		return Element{}, 0, errors.New("ber: truncated length")
	}
	lenByte := data[pos]
	pos++

	var value []byte
	if lenByte == 0x80 {
		// Indefinite length (must be constructed per BER).
		if !constructed {
			return Element{}, 0, errors.New("ber: indefinite length on primitive tag")
		}
		contentStart := pos
		var children []Element
		for {
			if pos+1 >= len(data) {
				return Element{}, 0, errors.New("ber: missing EOC for indefinite length")
			}
			if data[pos] == 0x00 && data[pos+1] == 0x00 {
				value = data[contentStart:pos]
				pos += 2
				return Element{
					Class:       class,
					Constructed: true,
					Tag:         tag,
					RawTag:      first,
					Value:       value,
					Children:    children,
				}, pos, nil
			}
			child, n, err := DecodeOne(data[pos:])
			if err != nil {
				return Element{}, 0, err
			}
			children = append(children, child)
			pos += n
		}
	}

	var contentLen int
	if lenByte&0x80 == 0 {
		contentLen = int(lenByte)
	} else {
		numOctets := int(lenByte & 0x7F)
		if numOctets == 0 || numOctets > 4 || pos+numOctets > len(data) {
			return Element{}, 0, fmt.Errorf("ber: invalid length octets %d", numOctets)
		}
		for i := 0; i < numOctets; i++ {
			contentLen = (contentLen << 8) | int(data[pos])
			pos++
		}
	}

	if contentLen < 0 || pos+contentLen > len(data) {
		return Element{}, 0, fmt.Errorf("ber: content length %d exceeds buffer %d", contentLen, len(data)-pos)
	}
	value = data[pos : pos+contentLen]
	pos += contentLen

	elem := Element{
		Class:       class,
		Constructed: constructed,
		Tag:         tag,
		RawTag:      first,
		Value:       value,
	}
	return elem, pos, nil
}

// DecodeChildren parses all sibling TLV elements contained in buf.
func DecodeChildren(buf []byte) ([]Element, error) {
	var out []Element
	pos := 0
	for pos < len(buf) {
		el, n, err := DecodeOne(buf[pos:])
		if err != nil {
			return nil, err
		}
		out = append(out, el)
		pos += n
	}
	return out, nil
}

// ParseChildren returns el.Children if already populated (indefinite length) or decodes el.Value.
func (el Element) ParseChildren() ([]Element, error) {
	if len(el.Children) > 0 {
		return el.Children, nil
	}
	if len(el.Value) == 0 {
		return nil, nil
	}
	return DecodeChildren(el.Value)
}

// DecodeInt decodes a signed BER integer.
func DecodeInt(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	var v int64
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range b {
		v = (v << 8) | int64(x)
	}
	return v
}

// DecodeUint decodes an unsigned BER integer.
func DecodeUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

// DecodeBool decodes a BER boolean.
func DecodeBool(b []byte) bool {
	return len(b) > 0 && b[0] != 0
}

// DecodeBitString decodes a BER BIT STRING into raw data bytes and total bit count.
func DecodeBitString(b []byte) (bits []byte, bitLen int, err error) {
	if len(b) == 0 {
		return nil, 0, errors.New("ber: empty bitstring")
	}
	unused := int(b[0])
	if unused > 7 {
		return nil, 0, fmt.Errorf("ber: invalid bitstring unused bits %d", unused)
	}
	data := b[1:]
	if len(data) == 0 {
		return nil, 0, nil
	}
	bitLen = len(data)*8 - unused
	if bitLen < 0 {
		bitLen = 0
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return cp, bitLen, nil
}

// BitStringGetBit returns bit index i (0 = MSB of byte 0, matching libiec61850 MmsValue_getBitStringBit).
func BitStringGetBit(data []byte, bitLen, idx int) bool {
	if idx < 0 || idx >= bitLen || idx/8 >= len(data) {
		return false
	}
	return (data[idx/8] & (1 << (7 - uint(idx%8)))) != 0
}

// BitStringAsUintLittle converts a bitstring to a uint64 where bit 0 -> bit 0 (matching libiec61850 MmsValue_getBitStringAsInteger).
func BitStringAsUintLittle(data []byte, bitLen int) uint64 {
	var v uint64
	n := bitLen
	if n > 64 {
		n = 64
	}
	for i := 0; i < n; i++ {
		if BitStringGetBit(data, bitLen, i) {
			v |= 1 << uint(i)
		}
	}
	return v
}

// DecodeMMSFloat decodes an MMS floating-point value (1-byte exponent width + IEEE-754 float32 or float64).
func DecodeMMSFloat(b []byte) (float64, error) {
	if len(b) == 5 && b[0] == 0x08 {
		bits := binary.BigEndian.Uint32(b[1:5])
		return float64(math.Float32frombits(bits)), nil
	}
	if len(b) == 9 && b[0] == 0x0B {
		bits := binary.BigEndian.Uint64(b[1:9])
		return math.Float64frombits(bits), nil
	}
	return 0, fmt.Errorf("ber: unsupported MMS float encoding len=%d", len(b))
}

// DecodeUtcTimeMs decodes an 8-byte IEC 61850 UTC Time into Unix milliseconds.
func DecodeUtcTimeMs(b []byte) int64 {
	if len(b) < 7 {
		return 0
	}
	sec := int64(binary.BigEndian.Uint32(b[0:4]))
	frac := uint64(b[4])<<16 | uint64(b[5])<<8 | uint64(b[6])
	ms := int64((frac*1000 + (1 << 23)) >> 24)
	return sec*1000 + ms
}

// DecodeBinaryTimeMs decodes a 4-byte or 6-byte MMS BinaryTime (TimeOfDay) into Unix milliseconds.
// Epoch for 6-byte BinaryTime is 1984-01-01T00:00:00Z (441763200s since 1970-01-01).
func DecodeBinaryTimeMs(b []byte) int64 {
	if len(b) == 6 {
		msOfDay := int64(binary.BigEndian.Uint32(b[0:4]))
		daysSince1984 := int64(binary.BigEndian.Uint16(b[4:6]))
		const epoch1984Sec = 441763200
		return (epoch1984Sec+daysSince1984*86400)*1000 + msOfDay
	}
	if len(b) == 4 {
		msOfDay := int64(binary.BigEndian.Uint32(b[0:4]))
		now := time.Now().UTC()
		midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		return midnight.UnixMilli() + msOfDay
	}
	return 0
}
