// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProgressiveAppendOwnership(t *testing.T) {
	for _, mode := range []string{"send", "expiry", "cancel", "concurrent", "budget", "bad-plan", "prepared"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Unix(100, 0)
			now := start
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, start.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots = []Slot{{250 * time.Microsecond, 5}, {500 * time.Microsecond, 5}, {750 * time.Microsecond, 5}, {2 * time.Millisecond, 5}}
			e, err := d.admitEpisode(plan, time.Millisecond, 2, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.holdPacketsMode([][]byte{{1}, {2}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			deadline := h.until
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var sent, escaped []byte
			var retained [][]byte
			calls := 0
			appendPlan := []int{0, 0, 1, 0}
			incoming := [][]byte{{3}}
			err = e.runProgressiveHeld(ctx, h, []int{1, 1, 0, 0}, func(_ context.Context, slot Slot, packets [][]byte) (PreparedSlot, error) {
				calls++
				if mode == "prepared" && calls == 1 {
					if err := h.AppendProgressive(incoming, appendPlan, 1); err != ErrReservation {
						t.Fatal("append during preparation", err)
					}
				}
				retained = append(retained, packets...)
				return PreparedSlot{OuterBytes: slot.OuterBytes, Send: func() error {
					for _, p := range packets {
						sent = append(sent, p[0])
					}
					return nil
				}}, nil
			}, func(_ context.Context, packets [][]byte) error {
				retained = append(retained, packets...)
				for _, p := range packets {
					escaped = append(escaped, p[0])
				}
				return e.SubmitExit(uint64(len(packets)), nil, func() error { return nil })
			}, clock, func(ctx context.Context, _, _ <-chan struct{}, due time.Time) error {
				now = due
				if calls != 1 || mode == "prepared" {
					return nil
				}
				if mode == "budget" || mode == "bad-plan" {
					cost := uint64(1000)
					want := ErrBudget
					if mode == "bad-plan" {
						appendPlan = []int{0, 1, 0, 0}
						cost = 1
						want = ErrSchedule
					}
					if err := h.AppendProgressive(incoming, appendPlan, cost); err != want {
						t.Fatal(err, want)
					}
					if len(h.packets) != 1 || e.exitLeft != 2 || incoming[0][0] != 3 {
						t.Fatal("rejection took ownership")
					}
					return nil
				}
				if mode == "concurrent" {
					var wg sync.WaitGroup
					var accepted atomic.Int32
					for i := 0; i < 16; i++ {
						wg.Add(1)
						go func() {
							defer wg.Done()
							if h.AppendProgressive(incoming, appendPlan, 1) == nil {
								accepted.Add(1)
							}
						}()
					}
					wg.Wait()
					if accepted.Load() != 1 {
						t.Fatal("slot accepted twice", accepted.Load())
					}
				} else if err := h.AppendProgressive(incoming, appendPlan, 1); err != nil {
					t.Fatal(err)
				}
				if h.until != deadline || e.exitLeft != 3 || e.progressiveTotal != 3 {
					t.Fatal("changed deadline or wrong permission")
				}
				incoming[0][0] = 99
				retained = append(retained, h.packets...)
				if mode == "expiry" {
					now = start.Add(4 * time.Millisecond)
					e.expire()
					return ErrReservation
				}
				if mode == "cancel" {
					cancel()
					return ctx.Err()
				}
				return nil
			})
			if mode == "cancel" {
				if err != context.Canceled || string(sent) != string([]byte{1}) || len(escaped) != 0 || d.HoldingStats().DroppedPackets != 2 {
					t.Fatal(err, sent, escaped, d.HoldingStats())
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if mode == "expiry" && (string(sent) != string([]byte{1}) || string(escaped) != string([]byte{2, 3})) {
				t.Fatal("rescue lost FIFO", sent, escaped)
			}
			if (mode == "send" || mode == "concurrent") && string(sent) != string([]byte{1, 2, 3}) {
				t.Fatal("append lost FIFO", sent)
			}
			if (mode == "budget" || mode == "bad-plan" || mode == "prepared") && string(sent) != string([]byte{1, 2}) {
				t.Fatal("rejected packets sent", sent)
			}
			for _, p := range retained {
				if p[0] != 0 {
					t.Fatal("plaintext retained")
				}
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil {
				t.Fatal("ownership residue", state, err)
			}
		})
	}
}
