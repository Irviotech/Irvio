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
	"time"
)

func hintBody(id, duration uint16) []byte {
	b := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], id)
	binary.BigEndian.PutUint16(b[4:], duration)
	return b
}

func coverFixture(t *testing.T) (*KeyCapabilities, time.Time) {
	t.Helper()
	local, _ := ParseCapabilities(capsBody(1))
	cat, _ := local.Catalog()
	aliases := []CoverProfileLimit{{7, 500}}
	policy, err := NewCoverPolicy(cat, 800, aliases, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	aliases[0].ID = 8
	k, err := NewKeyCapabilitiesWithCover(local, Capabilities{}, policy)
	if err != nil {
		t.Fatal(err)
	}
	k.Activate(true)
	return k, time.Unix(100, 0)
}

func TestCoverHintCounterExpiryAndOnce(t *testing.T) {
	k, now := coverFixture(t)
	if !k.AcceptHint(hintBody(7, 500), 0, now) {
		t.Fatal("first counter zero rejected")
	}
	if k.AcceptHint(hintBody(7, 500), 0, now.Add(200*time.Millisecond)) {
		t.Fatal("repeated counter refreshed expiry")
	}
	hint, ok := k.TakeHint(now.Add(300 * time.Millisecond))
	if !ok || hint.ProfileID != 7 || !hint.ExpiresAt.Equal(now.Add(500*time.Millisecond)) {
		t.Fatal(hint, ok)
	}
	if _, ok := k.TakeHint(now.Add(300 * time.Millisecond)); ok {
		t.Fatal("hint consumed twice")
	}
	if !k.AcceptHint(hintBody(0, 100), 1, now.Add(400*time.Millisecond)) {
		t.Fatal("default hint rejected")
	}
	if _, ok := k.TakeHint(now.Add(500 * time.Millisecond)); ok {
		t.Fatal("expired hint retained")
	}
}

func TestCoverHintLimitsAndLocalBinding(t *testing.T) {
	for _, variant := range []string{"zero", "too long", "alias limit", "unknown alias", "remote only", "old key", "unconfirmed", "disabled"} {
		t.Run(variant, func(t *testing.T) {
			k, now := coverFixture(t)
			body := hintBody(7, 500)
			switch variant {
			case "zero":
				body = hintBody(7, 0)
			case "too long":
				body = hintBody(0, 1001)
			case "alias limit":
				body = hintBody(7, 501)
			case "unknown alias":
				body = hintBody(8, 100)
			case "remote only":
				local, _ := ParseCapabilities(capsBody(2))
				k.local = local
				if k.Accept(capsBody(1)) != CapsAccepted {
					t.Fatal("fixture")
				}
			case "old key":
				k.Supersede()
			case "unconfirmed":
				k.Activate(false)
			case "disabled":
				k.hints.policy = CoverPolicy{}
			}
			if k.AcceptHint(body, 1, now) {
				t.Fatal("invalid hint accepted")
			}
			if _, ok := k.TakeHint(now); ok {
				t.Fatal("invalid hint effects")
			}
		})
	}
}

func TestCoverHintRateAndOrdering(t *testing.T) {
	k, now := coverFixture(t)
	if !k.AcceptHint(hintBody(0, 800), 10, now) {
		t.Fatal("fixture")
	}
	if k.AcceptHint(hintBody(0, 800), 11, now.Add(time.Millisecond)) {
		t.Fatal("rate limit")
	}
	if k.AcceptHint(hintBody(0, 800), 11, now.Add(200*time.Millisecond)) {
		t.Fatal("rate rejected counter replay")
	}
	if k.AcceptHint(hintBody(0, 800), 9, now.Add(200*time.Millisecond)) {
		t.Fatal("out of order")
	}
	if !k.AcceptHint(hintBody(0, 800), 12, now.Add(200*time.Millisecond)) {
		t.Fatal("fresh hint")
	}
	if k.AcceptHint(hintBody(0, 800), 13, now) {
		t.Fatal("backwards clock")
	}
	k.Retire()
	if _, ok := k.TakeHint(now.Add(300 * time.Millisecond)); ok {
		t.Fatal("retired hint")
	}
}

func TestCoverHintConcurrentConsumption(t *testing.T) {
	k, now := coverFixture(t)
	k.AcceptHint(hintBody(0, 800), 0, now)
	var wg sync.WaitGroup
	results := make(chan bool, 32)
	for range 32 {
		wg.Add(1)
		go func() { defer wg.Done(); _, ok := k.TakeHint(now); results <- ok }()
	}
	wg.Wait()
	close(results)
	n := 0
	for ok := range results {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatal(n)
	}
}

func TestCoverPolicyRejectsAmbiguousAliases(t *testing.T) {
	local, _ := ParseCapabilities(capsBody(1))
	cat, _ := local.Catalog()
	for _, aliases := range [][]CoverProfileLimit{{{0, 10}}, {{1, 0}}, {{1, 1001}}, {{1, 10}, {1, 20}}, make([]CoverProfileLimit, 65)} {
		if _, err := NewCoverPolicy(cat, 1000, aliases, time.Millisecond); err == nil {
			t.Fatal("invalid alias set")
		}
	}
}
