// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"encoding/binary"
	"sync"
	"testing"
)

func capsBody(id byte) []byte {
	b := make([]byte, 32)
	b[0] = 1
	b[3] = 1
	b[5] = 1
	b[7] = 1
	b[9] = 22
	b[10] = id
	b[29] = 1
	binary.BigEndian.PutUint16(b[30:], 1000)
	return b
}

func TestCapabilitiesOwnership(t *testing.T) {
	b := capsBody(7)
	c, err := ParseCapabilities(b)
	if err != nil {
		t.Fatal(err)
	}
	b[10] = 99
	out := c.Bytes()
	out[10] = 100
	cat, ok := c.Catalog()
	if !ok || cat.ID[0] != 7 || cat.Revision != 1 || cat.MaxDurationMS != 1000 {
		t.Fatal(cat, ok)
	}
}

func TestCapabilitiesInvalid(t *testing.T) {
	for _, offset := range []int{0, 1, 3, 5, 7, 9, 30} {
		b := capsBody(1)
		if offset == 1 {
			b[offset] = 1
		} else {
			b[offset] = 255
		}
		// Unknown revisions and features are intentionally permitted.
		if offset == 5 || offset == 7 {
			continue
		}
		if _, err := ParseCapabilities(b); err == nil {
			t.Fatalf("accepted invalid offset %d", offset)
		}
	}
	b := capsBody(1)
	for _, v := range [][]byte{nil, b[:31], append(b, 0), make([]byte, 513)} {
		if _, err := ParseCapabilities(v); err == nil {
			t.Fatal("accepted malformed caps")
		}
	}
	b[5] = 0
	if _, err := ParseCapabilities(b); err == nil {
		t.Fatal("zero feature")
	}
	b = capsBody(1)
	b[7] = 0
	if _, err := ParseCapabilities(b); err == nil {
		t.Fatal("zero revision")
	}
}

func TestKeyCapabilitiesLifecycle(t *testing.T) {
	c, _ := ParseCapabilities(capsBody(1))
	k, _ := NewKeyCapabilities(c)
	if k.Accept(c.Bytes()) != CapsIgnored {
		t.Fatal("unconfirmed accept")
	}
	k.Activate(true)
	if _, ok := k.ClaimFirst(); !ok {
		t.Fatal("first announcement missing")
	}
	if _, ok := k.ClaimFirst(); ok {
		t.Fatal("duplicate request")
	}
	if k.Accept(c.Bytes()) != CapsAccepted || k.Accept(c.Bytes()) != CapsRepeated || k.Accept(capsBody(2)) != CapsConflict {
		t.Fatal("snapshot rules")
	}
	k.Supersede()
	if k.Accept(capsBody(2)) != CapsIgnored {
		t.Fatal("old key accepted announcement")
	}
	if _, ok := k.Local(); !ok {
		t.Fatal("in-flight decoder lost")
	}
	newKey, _ := NewKeyCapabilities(c)
	newKey.Activate(true)
	if _, ok := newKey.Remote(); ok {
		t.Fatal("caps crossed generation")
	}
	k.Retire()
	k.Activate(true)
	if _, ok := k.Local(); ok {
		t.Fatal("retired key reactivated")
	}
}

func TestConcurrentCapsCommit(t *testing.T) {
	c, _ := ParseCapabilities(capsBody(1))
	k, _ := NewKeyCapabilities(c)
	k.Activate(true)
	var wg sync.WaitGroup
	results := make(chan CapsResult, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results <- k.Accept(capsBody(byte(i + 1))) }(i)
	}
	wg.Wait()
	close(results)
	accepted := 0
	for r := range results {
		if r == CapsAccepted {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatal(accepted)
	}
}

func TestUnknownCapsAndOrdering(t *testing.T) {
	b := []byte{1, 0, 0, 2, 0, 2, 0, 1, 0, 0, 0, 3, 0, 1, 0, 0}
	c, err := ParseCapabilities(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Catalog(); ok {
		t.Fatal("unknown feature enabled catalog")
	}
	b[11] = 2
	if _, err = ParseCapabilities(b); err == nil {
		t.Fatal("duplicate pair accepted")
	}
	b[5] = 3
	b[11] = 2
	if _, err = ParseCapabilities(b); err == nil {
		t.Fatal("out of order accepted")
	}
}

func TestPublicationBeforeAsyncSend(t *testing.T) {
	c, _ := ParseCapabilities(capsBody(1))
	k, _ := NewKeyCapabilities(c)
	k.Activate(true)
	announced, ok := k.ClaimFirst()
	if !ok {
		t.Fatal("first request")
	}
	local, ok := k.Local()
	if !ok || local.wire != announced.wire {
		t.Fatal("decoder not published before send")
	}
	if k.Accept(capsBody(2)) != CapsAccepted {
		t.Fatal("peer direction")
	}
	local, _ = k.Local()
	cat, _ := local.Catalog()
	if cat.ID[0] != 1 {
		t.Fatal("peer caps expanded local permission")
	}
}

func TestRetireAcceptOrdering(t *testing.T) {
	c, _ := ParseCapabilities(capsBody(1))
	for _, acceptFirst := range []bool{true, false} {
		k, _ := NewKeyCapabilities(c)
		k.Activate(true)
		if acceptFirst && k.Accept(c.Bytes()) != CapsAccepted {
			t.Fatal("accept before retire")
		}
		k.Retire()
		if k.Accept(c.Bytes()) != CapsIgnored {
			t.Fatal("accept after retire")
		}
		if _, ok := k.Remote(); ok {
			t.Fatal("retired permissions usable")
		}
	}
}

func FuzzCapabilities(f *testing.F) {
	f.Add(capsBody(1))
	f.Add([]byte{1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCapabilities(b)
		if err == nil {
			if !c.Valid() {
				t.Fatal("invalid success")
			}
			c.Catalog()
			if _, err := ParseCapabilities(c.Bytes()); err != nil {
				t.Fatal(err)
			}
		}
	})
}
