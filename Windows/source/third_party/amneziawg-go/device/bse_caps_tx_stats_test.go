// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"testing"
)

func TestBSECapsTXDiagnosticClassification(t *testing.T) {
	var c bseCapsTXCounters
	c.record(nil, true)
	c.record(bse.ErrBudget, true)
	c.record(&bse.RetryError{}, false)
	c.record(errBSECapsRateLimit, false)
	c.record(bse.ErrSchedule, false)
	c.record(errors.New("unreported internal detail"), false)
	if got := c.snapshot(); got != (BSECapsTXStats{BindAccepted: 1, BindFailed: 1, DeferredBudget: 1, RateExhausted: 1, PathOrKeyRejected: 1, OtherRejected: 1}) {
		t.Fatal(got)
	}
}

func TestBSECapsPreclaimPathDiagnostic(t *testing.T) {
	p, _ := bseLifecyclePeer(t)
	key := deriveBSEKey(t, p, true)
	if key.bsePacketizer == nil {
		t.Fatal("missing packetizer fixture")
	}
	for i := 0; i < 2; i++ {
		p.sendFirstBSECaps(key)
	}
	if got := p.device.bseStats.localCapsTX.snapshot(); got != (BSECapsTXStats{PreclaimPathDeferred: 2}) {
		t.Fatal(got)
	}
	if _, ok := p.claimBSECaps(key); !ok {
		t.Fatal("path deferral consumed first announcement")
	}
	legacy := &Keypair{}
	p.sendFirstBSECaps(legacy)
	if got := p.device.bseStats.localCapsTX.snapshot(); got.PreclaimPathDeferred != 2 {
		t.Fatal("legacy path counted", got)
	}
}
