// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"
	"time"
)

func TestBSEAdmissionRejectionDiagnostic(t *testing.T) {
	peer := &Peer{}
	peer.bseScheduler.profile.MaxHold = time.Millisecond
	for _, tc := range []struct {
		packets [][]byte
		stage   string
	}{
		{nil, "scheduler-lock-or-input"},
		{[][]byte{{42}}, "scheduler-or-key-state"},
	} {
		calls := 0
		accepted := peer.tryBSEScheduleObserved(nil, tc.packets, func(stage string) {
			calls++
			if stage != tc.stage {
				t.Errorf("stage=%s want=%s", stage, tc.stage)
			}
			if !peer.bseScheduler.TryLock() {
				t.Fatal("diagnostic callback retained scheduler lock")
			}
			peer.bseScheduler.Unlock()
		})
		if accepted || calls != 1 {
			t.Fatalf("accepted=%t callback count=%d", accepted, calls)
		}
		if len(tc.packets) != 0 && tc.packets[0][0] != 42 {
			t.Fatal("rejection modified caller packet")
		}
		if peer.tryBSESchedule(nil, tc.packets) {
			t.Fatal("uninstrumented call changed admission result")
		}
	}
}
