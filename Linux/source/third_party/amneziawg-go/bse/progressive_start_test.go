// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"testing"
	"time"
)

func TestProgressiveWorkerDelayedStart(t *testing.T) {
	for _, mode := range []string{"unclaimed", "claimed", "cancelled", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots = []Slot{{250 * time.Microsecond, 5}}
			e, err := d.admitEpisode(plan, 250*time.Microsecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.holdPacketsMode([][]byte{{1}, {2}, {3}}, 250*time.Microsecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var queued func()
			var escaped []byte
			var retained [][]byte
			var result error
			completed := 0
			prepare := func(context.Context, Slot, [][]byte) (PreparedSlot, error) {
				t.Fatal("expired slot prepared")
				return PreparedSlot{}, ErrSchedule
			}
			exit := func(_ context.Context, packets [][]byte) error {
				retained = packets
				for _, p := range packets {
					escaped = append(escaped, p[0])
				}
				return e.SubmitExit(1, nil, func() error { return nil })
			}
			done := func(err error) { result = err; completed++ }
			wait := func(context.Context, <-chan struct{}, <-chan struct{}, time.Time) error {
				t.Fatal("expired schedule waited")
				return ErrSchedule
			}
			launch := func(run func()) {
				if queued != nil {
					t.Fatal("duplicate launch")
				}
				queued = run
			}
			counts := []int{3}
			if mode != "unclaimed" {
				if mode == "rejected" {
					counts[0] = 2
				}
				err = e.startProgressiveHeld(ctx, h, counts, prepare, exit, done, clock, wait, launch)
				if mode == "rejected" {
					if err == nil || queued != nil || e.progressiveExitOwner {
						t.Fatal("invalid start took ownership")
					}
				} else {
					if err != nil || queued == nil {
						t.Fatal(err)
					}
					counts[0] = 0
					if err := e.startProgressiveHeld(ctx, h, []int{3}, prepare, exit, done, clock, wait, launch); err == nil {
						t.Fatal("duplicate claim accepted")
					}
				}
			}
			now = now.Add(4 * time.Millisecond)
			e.expire()
			if mode == "cancelled" {
				cancel()
			}
			if queued != nil {
				queued()
			}
			if mode == "claimed" {
				if result != nil || completed != 1 || string(escaped) != string([]byte{1, 2, 3}) || d.HoldingStats().WatchdogDroppedPackets != 0 {
					t.Fatal(result, completed, escaped, d.HoldingStats())
				}
			} else if len(escaped) != 0 {
				t.Fatal("unexpected send", escaped)
			}
			if mode == "cancelled" && (completed != 1 || result == nil) {
				t.Fatal("cancellation lost", result, completed)
			}
			if (mode == "unclaimed" || mode == "rejected") && d.HoldingStats().WatchdogDroppedPackets != 3 {
				t.Fatal("unclaimed batch not reclaimed", d.HoldingStats())
			}
			for _, p := range retained {
				if p[0] != 0 {
					t.Fatal("plaintext retained")
				}
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil {
				t.Fatal("ownership leak", state, err)
			}
		})
	}
}
