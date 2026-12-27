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

func TestEpisodeWatchdogCountsOnlyOwnedDrops(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "held", true: "pending-exit"}[pending], func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			var fire func()
			e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 3, func() time.Time { return now }, func(_ time.Duration, f func()) *time.Timer { fire = f; return nil })
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.holdPacketsMode([][]byte{{1}, {2}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			first, err := h.TakePrefix(1)
			if err != nil {
				t.Fatal(err)
			}
			if pending {
				now = now.Add(time.Millisecond)
				if _, err := d.State(now); err != nil {
					t.Fatal(err)
				}
			}
			fire()
			fire()
			stats := d.HoldingStats()
			if stats.DroppedPackets != 1 || stats.WatchdogDroppedPackets != 1 || stats.TransferredPackets != 1 || first[0][0] != 1 {
				t.Fatal(stats)
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 {
				t.Fatal(state, err)
			}
		})
	}
}
