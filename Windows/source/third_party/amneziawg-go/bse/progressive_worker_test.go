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

func TestProgressiveWorkerOwnership(t *testing.T) {
	for _, mode := range []string{"success", "expiry", "timer-expiry", "displaced-first", "displaced-remainder", "watchdog", "watchdog-cancel", "late-prepare", "late-admit", "watchdog-prepare", "watchdog-all", "watchdog-exit", "prepare-error", "send-error", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Unix(100, 0)
			now := start
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots = []Slot{{250 * time.Microsecond, 5}, {750 * time.Microsecond, 5}, {2 * time.Millisecond, 5}}
			e, err := d.admitEpisode(plan, time.Millisecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.holdPacketsMode([][]byte{{1}, {2}, {3}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var sent, escaped []byte
			var retained [][]byte
			calls, releases := 0, 0
			counts := []int{1, 2, 0}
			if mode == "watchdog-all" {
				counts = []int{3, 0, 0}
			}
			err = e.runProgressiveHeld(ctx, h, counts, func(_ context.Context, s Slot, packets [][]byte) (PreparedSlot, error) {
				calls++
				retained = append(retained, packets...)
				p := PreparedSlot{OuterBytes: s.OuterBytes, Release: func() { releases++ }, Send: func() error {
					for _, packet := range packets {
						sent = append(sent, packet[0])
					}
					if mode == "send-error" {
						return ErrSchedule
					}
					return nil
				}}
				if mode == "prepare-error" {
					return p, ErrSchedule
				}
				if mode == "late-admit" {
					p.Admit = func() error { now = start.Add(4 * time.Millisecond); return nil }
				}
				if mode == "late-prepare" || mode == "watchdog-prepare" || mode == "watchdog-all" {
					now = start.Add(4 * time.Millisecond)
					if mode != "late-prepare" {
						e.expire()
					}
				}
				return p, nil
			}, func(_ context.Context, packets [][]byte) error {
				if mode == "watchdog-exit" {
					e.expire()
				}
				retained = append(retained, packets...)
				for _, p := range packets {
					escaped = append(escaped, p[0])
				}
				return e.SubmitExit(1, nil, func() error { return nil })
			}, clock, func(ctx context.Context, _ <-chan struct{}, _ <-chan struct{}, due time.Time) error {
				now = due
				if calls == 0 && mode == "displaced-first" || calls == 1 && mode == "displaced-remainder" {
					if err := d.transmit(1, clock, func() error { return nil }); err != nil {
						t.Fatal("ordinary domain send", err)
					}
					if d.exitHeld != h || !now.Before(h.until) {
						t.Fatal("fixture failed to displace before deadline")
					}
					return nil
				}
				if calls == 1 && (mode == "watchdog" || mode == "watchdog-cancel") {
					now = start.Add(4 * time.Millisecond)
					e.expire()
					e.expire()
					if _, _, _, ok := e.Due(); ok || d.HoldingStats().WatchdogDroppedPackets != 0 {
						t.Fatal("watchdog allowed another slot or dropped the paid remainder")
					}
					if mode == "watchdog-cancel" {
						cancel()
						return ctx.Err()
					}
					return ErrReservation
				}
				if calls == 1 && mode == "timer-expiry" {
					now = start.Add(time.Millisecond)
					if _, err := d.State(now); err != nil {
						t.Fatal(err)
					}
					return nil
				}
				if calls == 1 && (mode == "expiry" || mode == "watchdog-exit") {
					now = start.Add(time.Millisecond)
					return ErrHoldDeadline
				}
				if calls == 1 && mode == "cancel" {
					cancel()
					return ctx.Err()
				}
				return nil
			})
			rescue := mode == "late-prepare" || mode == "late-admit" || mode == "watchdog-prepare" || mode == "watchdog-all"
			wantOK := mode == "success" || mode == "expiry" || mode == "timer-expiry" || mode == "displaced-first" || mode == "displaced-remainder" || mode == "watchdog" || rescue || mode == "watchdog-exit"
			if (err == nil) != wantOK {
				t.Fatal(mode, err)
			}
			if mode == "success" && string(sent) != string([]byte{1, 2, 3}) {
				t.Fatal("missing scheduled data", sent)
			}
			if (mode == "expiry" || mode == "timer-expiry" || mode == "watchdog") && (string(sent) != string([]byte{1}) || string(escaped) != string([]byte{2, 3})) {
				t.Fatal("replayed prefix", sent, escaped)
			}
			if mode == "displaced-first" && (len(sent) != 0 || string(escaped) != string([]byte{1, 2, 3})) {
				t.Fatal("displaced batch lost or replayed", sent, escaped)
			}
			if mode == "displaced-remainder" && (string(sent) != string([]byte{1}) || string(escaped) != string([]byte{2, 3})) {
				t.Fatal("displaced remainder lost or replayed", sent, escaped)
			}
			if rescue && (len(sent) != 0 || string(escaped) != string([]byte{1, 2, 3}) || d.HoldingStats().DroppedBeforeSendPackets != 0) {
				t.Fatal("unsent prefix lost", sent, escaped, d.HoldingStats())
			}
			if mode == "prepare-error" && (len(sent) != 0 || string(escaped) != string([]byte{2, 3}) || d.HoldingStats().DroppedBeforeSendPackets != 1) {
				t.Fatal(sent, escaped, d.HoldingStats())
			}
			if (mode == "cancel" || mode == "watchdog-cancel" || mode == "send-error") && (string(sent) != string([]byte{1}) || len(escaped) != 0) {
				t.Fatal("unsafe retry", sent, escaped)
			}
			if releases != calls {
				t.Fatal("release mismatch", releases, calls)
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
