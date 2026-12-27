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

func TestProgressiveAppendForExit(t *testing.T) {
	for _, mode := range []string{"before-worker", "prepared-prefix", "cancel", "handed-off", "expired-hold"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots = []Slot{{250 * time.Microsecond, 5}, {2 * time.Millisecond, 5}}
			e, err := d.admitEpisode(plan, time.Millisecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Cancel()
			h, err := e.holdPacketsMode([][]byte{{1}, {2}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			var run func()
			var sent []byte
			var result error
			counts := []int{1, 1}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err = e.startProgressiveHeld(ctx, h, counts,
				func(_ context.Context, slot Slot, packets [][]byte) (PreparedSlot, error) {
					if mode == "prepared-prefix" {
						if err := h.AppendForExit([][]byte{{3}}, 1); err != nil {
							t.Fatal(err)
						}
					}
					return PreparedSlot{OuterBytes: slot.OuterBytes, Send: func() error {
						for _, packet := range packets {
							sent = append(sent, packet[0])
						}
						return nil
					}}, nil
				},
				func(_ context.Context, packets [][]byte) error {
					before, _ := d.State(now)
					if err := h.AppendForExit([][]byte{{4}}, 1); err != ErrReservation {
						t.Fatal("worker-owned exit accepted late append", err)
					}
					after, _ := d.State(now)
					if before != after {
						t.Fatal("late append changed budget")
					}
					return e.SubmitExit(1, nil, func() error {
						for _, packet := range packets {
							sent = append(sent, packet[0])
						}
						return nil
					})
				}, func(err error) { result = err }, clock,
				func(_ context.Context, _, _ <-chan struct{}, due time.Time) error {
					if due.After(now) {
						now = due
					}
					if e.drainRequested {
						return ErrHoldDeadline
					}
					return nil
				}, func(f func()) { run = f })
			if err != nil {
				t.Fatal(err)
			}
			if mode == "handed-off" || mode == "expired-hold" {
				if mode == "handed-off" {
					if err := h.RequestProgressiveExit(); err != nil {
						t.Fatal(err)
					}
				} else {
					now = now.Add(time.Millisecond)
					if _, err := d.State(now); err != nil {
						t.Fatal(err)
					}
				}
				if d.exitHeld != h {
					t.Fatal("missing handoff")
				}
				if err := h.AppendForExit([][]byte{{3}}, 1); err != nil {
					t.Fatal(err)
				}
				if d.held != nil || !h.closed {
					t.Fatal("handoff reopened holding")
				}
			}
			if mode == "before-worker" || mode == "cancel" {
				before, _ := d.State(now)
				for _, invalid := range []struct {
					packets [][]byte
					cost    uint64
				}{
					{nil, 1}, {[][]byte{{}}, 1}, {[][]byte{{3}}, 0}, {[][]byte{{3}}, 1000},
				} {
					if err := h.AppendForExit(invalid.packets, invalid.cost); err == nil {
						t.Fatal("invalid append accepted")
					}
				}
				after, _ := d.State(now)
				if before != after || e.progressiveTotal != 2 || len(h.packets) != 2 || e.drainRequested {
					t.Fatal("rejection changed ownership/budget", before, after)
				}
				if err := h.AppendForExit([][]byte{{3}}, 1); err != nil {
					t.Fatal(err)
				}
				if err := h.RequestProgressiveExit(); err != nil {
					t.Fatal("non-idempotent request", err)
				}
				if _, ok := h.ProgressiveAppendWindow(); ok {
					t.Fatal("draining queue reopened")
				}
				if mode == "cancel" {
					cancel()
				}
			}
			run()
			if mode == "cancel" {
				if len(sent) != 0 || result == nil {
					t.Fatal(sent, result)
				}
			} else if result != nil || string(sent) != string([]byte{1, 2, 3}) {
				t.Fatal(sent, result)
			}
			if err := e.Cancel(); err != nil {
				t.Fatal(err)
			}
			if err := h.RequestProgressiveExit(); err != ErrReservation {
				t.Fatal("closed grant", err)
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 {
				t.Fatal(state, err)
			}
		})
	}
}
