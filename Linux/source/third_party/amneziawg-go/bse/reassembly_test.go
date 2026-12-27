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
	"time"
)

func testIP() []byte {
	p := make([]byte, 40)
	p[0] = 0x45
	p[12] = 10
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	return p
}
func part(id uint64, offset, total int, data []byte) []byte {
	b := make([]byte, 12+len(data))
	binary.BigEndian.PutUint64(b, id)
	binary.BigEndian.PutUint16(b[8:], uint16(offset))
	binary.BigEndian.PutUint16(b[10:], uint16(total))
	copy(b[12:], data)
	return b
}

func TestReassemblyOrdersAndOwnership(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		r, _ := NewReassembler(128, 1<<20, 1500)
		now := time.Now()
		ip := testIP()
		a, b := part(1, 0, 40, ip[:15]), part(1, 15, 40, ip[15:])
		if reverse {
			a, b = b, a
		}
		if p, e := r.Add(1, 1, a, now); p != nil || e != nil {
			t.Fatal(p, e)
		}
		copy(a[12:], bytes.Repeat([]byte{255}, len(a)-12))
		p, e := r.Add(1, 1, b, now.Add(time.Millisecond))
		if e != nil || !bytes.Equal(ip, p) {
			t.Fatal(p, e)
		}
		if objects, n := r.Usage(); objects != 0 || n != 0 {
			t.Fatal(objects, n)
		}
	}
}

func TestDuplicateDoesNotExtendExpiry(t *testing.T) {
	r, _ := NewReassembler(128, 1<<20, 1500)
	now := time.Now()
	ip := testIP()
	a := part(1, 0, 40, ip[:15])
	r.Add(1, 1, a, now)
	r.Add(1, 1, a, now.Add(249*time.Millisecond))
	r.Sweep(now.Add(250 * time.Millisecond))
	if n, b := r.Usage(); n != 0 || b != 0 {
		t.Fatal(n, b)
	}
}

func TestReassemblyIsolationAndConflict(t *testing.T) {
	r, _ := NewReassembler(128, 1<<20, 1500)
	now := time.Now()
	ip := testIP()
	a, b := part(1, 0, 40, ip[:15]), part(1, 15, 40, ip[15:])
	r.Add(1, 1, a, now)
	if p, e := r.Add(1, 2, b, now); p != nil || e != nil {
		t.Fatal(p, e)
	}
	if p, e := r.Add(2, 1, b, now); p != nil || e != nil {
		t.Fatal(p, e)
	}
	r.DropGeneration(1, 1)
	if n, _ := r.Usage(); n != 2 {
		t.Fatal(n)
	}
	conflict := part(1, 14, 40, ip[14:])
	if _, e := r.Add(1, 2, conflict, now); e != ErrFragment {
		t.Fatal(e)
	}
	if n, _ := r.Usage(); n != 1 {
		t.Fatal(n)
	}
}

func TestReassemblyLimits(t *testing.T) {
	r, _ := NewReassembler(128, 1<<20, 1500)
	now := time.Now()
	ip := testIP()
	for i := 0; i < 64; i++ {
		if _, e := r.Add(1, 1, part(uint64(i), 0, 40, ip[:15]), now); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := r.Add(1, 2, part(100, 0, 40, ip[:15]), now); e != ErrReassemblyLimit {
		t.Fatal(e)
	}
	r, _ = NewReassembler(1, 20, 1500)
	r.Add(1, 1, part(1, 0, 40, ip[:15]), now)
	if _, e := r.Add(2, 1, part(1, 0, 40, ip[:15]), now); e != ErrReassemblyLimit {
		t.Fatal(e)
	}
	if _, e := r.Add(1, 1, part(1, 15, 40, ip[15:]), now); e != ErrReassemblyLimit {
		t.Fatal(e)
	}
	if n, b := r.Usage(); n != 0 || b != 0 {
		t.Fatal(n, b)
	}
}

func TestIPExactLength(t *testing.T) {
	ip := testIP()
	if src, e := ValidateIP(ip, 1500); e != nil || src.String() != "10.0.0.0" {
		t.Fatal(src, e)
	}
	if _, e := ValidateIP(append(ip, 0), 1500); e == nil {
		t.Fatal("trailing bytes")
	}
	ip[0] = 0x44
	if _, e := ValidateIP(ip, 1500); e == nil {
		t.Fatal("invalid IHL")
	}
	v6 := make([]byte, 40)
	v6[0] = 0x60
	v6[8] = 0x20
	if _, e := ValidateIP(v6, 1500); e != nil {
		t.Fatal(e)
	}
	if _, e := ValidateIP(append(v6, 0), 1500); e == nil {
		t.Fatal("IPv6 jumbogram/trailer")
	}
}

func FuzzReassembly(f *testing.F) {
	ip := testIP()
	f.Add(part(1, 0, 40, ip[:15]), part(1, 15, 40, ip[15:]))
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		r, _ := NewReassembler(4, 8192, 1500)
		now := time.Unix(1, 0)
		for i, body := range [][]byte{a, a, b, b} {
			packet, err := r.Add(1, 1, body, now.Add(time.Duration(i)*time.Millisecond))
			if packet != nil {
				if err != nil {
					t.Fatal("packet returned with error")
				}
				if _, e := ValidateIP(packet, 1500); e != nil {
					t.Fatal(e)
				}
			}
			if objects, n := r.Usage(); objects > 4 || n > 8192 || objects < 0 || n < 0 {
				t.Fatal(objects, n)
			}
		}
		r.Sweep(now.Add(time.Second))
		if n, b := r.Usage(); n != 0 || b != 0 {
			t.Fatal("expiry residue", n, b)
		}
	})
}
