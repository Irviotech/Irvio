// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitselector

import (
	"testing"
	"time"
)

func TestInitialConnectOutlivesFastFailoverBudget(t *testing.T) {
	h := newSelectorHarness(t, false)
	h.respondBatch(t, h.candidates(t, 1)...)
	call := waitConnectorCall(t, h.connector.calls)
	deadline, ok := call.ctx.Deadline()
	if !ok || time.Until(deadline) < 8*time.Second {
		t.Fatalf("initial deadline too short: %v", deadline)
	}
	select {
	case <-call.ctx.Done():
		t.Fatal("initial connection canceled at fast failover deadline")
	case <-time.After(defaultFastConnectTimeout + 200*time.Millisecond):
	}
	connectSuccess(call, newFakeExitConnection())
	waitSelectorEvent(t, h.selector.Events(), EventActivePromoted)
}

func TestInitialConnectTimeoutRemainsBounded(t *testing.T) {
	h := newSelectorHarness(t, false)
	h.respondBatch(t, h.candidates(t, 1)...)
	call := waitConnectorCall(t, h.connector.calls)
	timer := h.clock.nextLiveTimer(t, defaultInitialConnectTimeout)
	timer.fire(h.clock.advance(defaultInitialConnectTimeout))
	select {
	case <-call.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("initial timeout did not cancel connector")
	}
}

func TestInitialConnectResumesWithInitialBudget(t *testing.T) {
	h := newSelectorHarness(t, false)
	h.respondBatch(t, h.candidates(t, 1)...)
	_ = waitConnectorCall(t, h.connector.calls)
	if err := h.selector.UpdateUnderlay(UnderlayState{NetworkGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	if err := h.selector.UpdateUnderlay(UnderlayState{NetworkGeneration: 2, IPv4Usable: true}); err != nil {
		t.Fatal(err)
	}
	resumed := waitConnectorCall(t, h.connector.calls)
	deadline, ok := resumed.ctx.Deadline()
	if !ok || time.Until(deadline) < 8*time.Second {
		t.Fatal("resumed initial attempt used fast budget")
	}
	connectSuccess(resumed, newFakeExitConnection())
	waitSelectorEvent(t, h.selector.Events(), EventActivePromoted)
}
