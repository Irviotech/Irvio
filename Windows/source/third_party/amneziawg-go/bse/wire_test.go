// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDummyGolden(t *testing.T) {
	b, err := Encode(nil, nil)
	if err != nil || !bytes.Equal(b, []byte{0xb2, 0, 0, 0}) {
		t.Fatalf("%x %v", b, err)
	}
	c, err := Parse(append(b, 1, 2, 3))
	if err != nil || len(c.Records) != 0 || !bytes.Equal(c.Padding, []byte{1, 2, 3}) {
		t.Fatal(c, err)
	}
}

func TestCompleteValidation(t *testing.T) {
	good, err := Encode([]Record{{FullIP, []byte{0x45}}, {0xe1, nil}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(good)
	if err != nil || len(c.Records) != 2 {
		t.Fatal(c, err)
	}
	good[9] = 0x04
	c, err = Parse(good)
	if err == nil || len(c.Records) != 0 {
		t.Fatal("partial container escaped validation")
	}
}

func TestBoundaries(t *testing.T) {
	for _, b := range [][]byte{nil, {0xb1, 0, 0, 0}, {0xb2, 1, 0, 0}, {0xb2, 0, 0, 1}, {0xb2, 0, 0, 4, 0x81, 1, 0, 0}, {0xb2, 0, 0, 4, 0x81, 0, 0, 1}} {
		if _, err := Parse(b); err == nil {
			t.Fatalf("accepted %x", b)
		}
	}
	records := make([]Record, 64)
	for i := range records {
		records[i] = Record{Type: 0x81}
	}
	b, err := Encode(records, nil)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, 0x81, 0, 0, 0)
	binary.BigEndian.PutUint16(b[2:4], 260)
	if _, err = Parse(b); err == nil {
		t.Fatal("65 records accepted")
	}
	if _, err = Encode(append(records, Record{Type: 0x81}), nil); err == nil {
		t.Fatal("65 records encoded")
	}
}

func TestOptionalCapsAndControl(t *testing.T) {
	b, err := Encode([]Record{{RxCaps, nil}, {FullIP, []byte{0x60}}, {RxCaps, nil}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil || !c.CapsInvalid || len(c.Records) != 3 {
		t.Fatal(c, err)
	}
	control := Record{Control, []byte{1, 0, 0, 0, 0, 0, 0, 0}}
	if _, err = Encode([]Record{control}, nil); err != nil {
		t.Fatal("invalid duration is semantic, not envelope", err)
	}
	if _, err = Encode([]Record{control, control}, nil); err == nil {
		t.Fatal("duplicate control")
	}
}

func TestFragmentBounds(t *testing.T) {
	body := make([]byte, 13)
	binary.BigEndian.PutUint16(body[10:12], 1)
	if _, err := Encode([]Record{{Fragment, body}}, nil); err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(body[8:10], 1)
	if _, err := Encode([]Record{{Fragment, body}}, nil); err == nil {
		t.Fatal("out of bounds fragment")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{0xb2, 0, 0, 0})
	f.Add([]byte{0xb2, 0, 0, 4, 0x81, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b)
		if err != nil {
			if len(c.Records) != 0 {
				t.Fatal("partial result")
			}
			return
		}
		if len(c.Records) > 64 {
			t.Fatal("unbounded records")
		}
		if len(b) <= 65535 {
			encoded, err := Encode(c.Records, c.Padding)
			if err != nil || !bytes.Equal(encoded, b) {
				t.Fatal("round trip failed", err)
			}
		}
	})
}
