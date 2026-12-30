package ber

import (
	"bytes"
	"math"
	"testing"
)

func TestBERPrimitivesAndIndefiniteLength(t *testing.T) {
	// Signed int round-trip
	for _, v := range []int64{0, 1, -1, 127, 128, -128, -129, 32767, -32768, 1735520000} {
		b := EncodeIntBytes(v)
		if got := DecodeInt(b); got != v {
			t.Fatalf("DecodeInt(%d) = %d (bytes=%x)", v, got, b)
		}
	}

	// Float32 round-trip
	fb := EncodeMMSFloat32Bytes(12.5)
	fv, err := DecodeMMSFloat(fb)
	if err != nil || math.Abs(fv-12.5) > 1e-6 {
		t.Fatalf("DecodeMMSFloat = %v err=%v", fv, err)
	}

	// UtcTime round-trip
	const tsMs int64 = 1735520600123
	ub := EncodeUtcTimeBytes(tsMs, 0x0A)
	gotMs := DecodeUtcTimeMs(ub)
	if math.Abs(float64(gotMs-tsMs)) > 1 {
		t.Fatalf("DecodeUtcTimeMs = %d, want ~%d", gotMs, tsMs)
	}

	// OID encoding: 1.3.9999.33
	oid, err := EncodeOIDBytes("1,3,9999,33")
	if err != nil {
		t.Fatalf("EncodeOIDBytes failed: %v", err)
	}
	wantOID := []byte{0x2B, 0xCE, 0x0F, 0x21}
	if !bytes.Equal(oid, wantOID) {
		t.Fatalf("OID = %x, want %x", oid, wantOID)
	}

	// Indefinite-length constructed decoding
	child1 := EncodeTLV(ClassContext, false, 0, EncodeIntBytes(42))
	child2 := EncodeTLV(ClassContext, false, 1, []byte("hello"))
	indef := append([]byte{0x30, 0x80}, child1...)
	indef = append(indef, child2...)
	indef = append(indef, 0x00, 0x00)

	el, n, err := DecodeOne(indef)
	if err != nil || n != len(indef) {
		t.Fatalf("DecodeOne indefinite failed: n=%d len=%d err=%v", n, len(indef), err)
	}
	kids, err := el.ParseChildren()
	if err != nil || len(kids) != 2 {
		t.Fatalf("ParseChildren = %d err=%v", len(kids), err)
	}
	if DecodeInt(kids[0].Value) != 42 || string(kids[1].Value) != "hello" {
		t.Fatalf("unexpected children: %+v", kids)
	}

	// BitString IEC 61850 bit indexing
	bs := EncodeBitStringFromBits([]bool{false, true, false, true, true})
	data, bitLen, err := DecodeBitString(bs)
	if err != nil || bitLen != 5 {
		t.Fatalf("DecodeBitString = len=%d err=%v", bitLen, err)
	}
	if BitStringGetBit(data, bitLen, 0) || !BitStringGetBit(data, bitLen, 1) || !BitStringGetBit(data, bitLen, 3) || !BitStringGetBit(data, bitLen, 4) {
		t.Fatalf("unexpected bit values in %x", data)
	}
	if got := BitStringAsUintLittle(data, bitLen); got != (1<<1 | 1<<3 | 1<<4) {
		t.Fatalf("BitStringAsUintLittle = 0x%x", got)
	}
}
