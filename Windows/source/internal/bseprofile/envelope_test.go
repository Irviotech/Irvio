// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bseprofile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
)

func TestEnvelope(t *testing.T) {
	a, err := NewAttempt()
	if err != nil {
		t.Fatal(err)
	}
	binding := [32]byte{1}
	plain := bytes.Repeat([]byte{0x72}, 64)
	wire, err := Seal(a.PublicKey(), binding, plain)
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Open(binding, wire)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("roundtrip: %v", err)
	}
	if bytes.Contains(wire, plain) {
		t.Fatal("plaintext in wire")
	}
	other, err := NewAttempt()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(binding, wire); err == nil {
		t.Fatal("wrong attempt accepted")
	}
	if _, err := a.Open([32]byte{2}, wire); err == nil {
		t.Fatal("wrong context accepted")
	}
	for n := range wire {
		bad := bytes.Clone(wire)
		bad[n] ^= 1
		if _, err := a.Open(binding, bad); err == nil {
			t.Fatalf("tampering accepted at %d", n)
		}
	}
	for n := 0; n < len(wire); n++ {
		if _, err := a.Open(binding, wire[:n]); err == nil {
			t.Fatalf("truncation accepted at %d", n)
		}
	}
	wire2, err := Seal(a.PublicKey(), binding, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wire, wire2) {
		t.Fatal("fresh envelopes reused randomness")
	}
	for _, bad := range [][]byte{nil, make([]byte, 31), make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		if _, err := Seal(bad, binding, plain); err == nil {
			t.Fatal("invalid public key accepted")
		}
	}
	for _, bad := range [][]byte{nil, make([]byte, MaxPlaintext+1)} {
		if _, err := Seal(a.PublicKey(), binding, bad); err == nil {
			t.Fatal("invalid size accepted")
		}
	}
	if _, err := Seal(a.PublicKey(), [32]byte{}, plain); err == nil {
		t.Fatal("empty binding accepted")
	}
	if _, err := (*Attempt)(nil).Open(binding, wire); err == nil {
		t.Fatal("nil attempt accepted")
	}
	encoded, err := json.Marshal(a)
	if err != nil || string(encoded) != `"[redacted]"` {
		t.Fatal("JSON redaction")
	}
	if fmt.Sprintf("%#v", a) != "BSE profile attempt [redacted]" {
		t.Fatal("format redaction")
	}
}
