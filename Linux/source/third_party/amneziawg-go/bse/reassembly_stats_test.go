// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"testing"
	"time"
)

func TestReassemblyExpiryDiagnostics(t *testing.T) {
	r, _ := NewReassembler(128, 1<<20, 1500)
	now := time.Unix(100, 0)
	ip := testIP()
	fragment := part(1, 0, len(ip), ip[:15])
	if _, err := r.Add(1, 1, fragment, now); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(1, 1, fragment, now.Add(249*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	want := ReassemblyStats{Objects: 1, Bytes: 15}
	if r.Stats() != want || r.Stats() != want {
		t.Fatal("observation changed storage", r.Stats())
	}
	r.Sweep(now.Add(250 * time.Millisecond))
	r.Sweep(now.Add(time.Second))
	r.DropGeneration(1, 1)
	if r.Stats() != (ReassemblyStats{Expired: 1}) {
		t.Fatal("expiry double-counted", r.Stats())
	}
	if _, err := r.Add(1, 2, fragment, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	r.DropGeneration(1, 2)
	r.DropGeneration(1, 2)
	if r.Stats() != (ReassemblyStats{Expired: 1, GenerationDropped: 1}) {
		t.Fatal("generation cleanup counted as expiry", r.Stats())
	}
}
