// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEAutomaticBusyPreservesOwnedQueue(t *testing.T) {
	p, key, _, _ := receiveFixture(t)
	p.isRunning.Store(true)
	p.bseScheduler.active = true
	p.bseScheduler.profile = bse.ScheduleProfile{Active: bse.ModeProfile{MinSlots: 1}}
	controller, err := bse.NewModeController(bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	p.bseMode.Store(controller)
	if err := controller.SetQueueNow(2048); err != nil {
		t.Fatal(err)
	}
	before, err := controller.StateNow()
	if err != nil || before.Mode != bse.Bulk {
		t.Fatal(before, err)
	}
	packet := receiveIP(false, 1)
	if p.tryBSESchedule(key, [][]byte{packet}) {
		t.Fatal("busy scheduler accepted another batch")
	}
	after, err := controller.StateNow()
	if err != nil || after != before {
		t.Fatalf("rejected contender changed the owned queue: before=%+v after=%+v err=%v", before, after, err)
	}
	if packet[0] != 0x45 {
		t.Fatal("rejected contender lost input ownership")
	}
}
