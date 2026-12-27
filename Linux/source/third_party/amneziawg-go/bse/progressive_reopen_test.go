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

func TestProgressiveReopenFundsNewHold(t *testing.T) {
	for _, mode := range []string{"send", "expiry", "cancel", "budget"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Unix(100, 0)
			now := start
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, start.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots = []Slot{{250 * time.Microsecond, 5}, {750 * time.Microsecond, 5}, {1500 * time.Microsecond, 5}, {3 * time.Millisecond, 5}}
			e, err := d.admitEpisode(plan, time.Millisecond, 1, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			var timers []func()
			h, err := e.holdPacketsMode([][]byte{{1}}, time.Millisecond, func(_ time.Duration, f func()) *time.Timer { timers = append(timers, f); return nil }, true)
			if err != nil {
				t.Fatal(err)
			}
			oldDone := h.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			var sent, escaped []byte
			var reopened []byte
			err = e.runProgressiveHeld(ctx, h, []int{1, 0, 0, 0}, func(_ context.Context, slot Slot, packets [][]byte) (PreparedSlot, error) {
				calls++
				return PreparedSlot{OuterBytes: slot.OuterBytes, Send: func() error {
					for _, p := range packets {
						sent = append(sent, p[0])
					}
					return nil
				}}, nil
			}, func(_ context.Context, packets [][]byte) error {
				for _, p := range packets {
					escaped = append(escaped, p[0])
				}
				return e.SubmitExit(1, nil, func() error { return nil })
			}, clock, func(ctx context.Context, _, _ <-chan struct{}, due time.Time) error {
				now = due
				if calls == 1 {
					if !h.closed || d.held != nil {
						t.Fatal("first batch did not empty")
					}
					window, ok := h.ProgressiveAppendWindow()
					if !ok || window.FirstSlot != 1 || len(window.Slots) != 2 {
						t.Fatal(window, ok)
					}
					var competitor *Reservation
					if mode == "budget" {
						state, err := d.budget.State(now)
						if err != nil {
							t.Fatal(err)
						}
						competitor, err = d.budget.Reserve((state.TokenHundredths-state.ReservedHundredths)/100, now)
						if err != nil {
							t.Fatal(err)
						}
					}
					before, _ := d.budget.State(now)
					input := [][]byte{{2}}
					appendErr := h.AppendProgressive(input, []int{0, 0, 1, 0}, 1)
					if mode == "budget" {
						if appendErr != ErrBudget || !h.closed || h.timerGeneration != 1 || d.held != nil || d.budget.hold != nil || input[0][0] != 2 {
							t.Fatal("failed reopen took ownership", appendErr)
						}
						after, _ := d.budget.State(now)
						if after != before {
							t.Fatal("failed reopen changed reservation", before, after)
						}
						if err := d.budget.Release(competitor); err != nil {
							t.Fatal(err)
						}
						return nil
					}
					if appendErr != nil {
						t.Fatal(appendErr)
					}
					after, _ := d.budget.State(now)
					if after.TokenHundredths != before.TokenHundredths || after.ReservedHundredths-before.ReservedHundredths != 200 || h.until != now.Add(time.Millisecond) {
						t.Fatal("unfunded new hold", before, after, h.until)
					}
					if h.Done() == oldDone || len(timers) != 2 {
						t.Fatal("timer generation not renewed")
					}
					timers[0]()
					if h.closed || d.held != h || len(h.packets) != 1 {
						t.Fatal("old timer stopped new hold")
					}
					reopened = h.packets[0]
					input[0][0] = 99
					if mode == "cancel" {
						cancel()
						return ctx.Err()
					}
				}
				if calls == 2 && mode == "expiry" {
					now = h.until
					timers[1]()
					return ErrHoldDeadline
				}
				return nil
			})
			if mode == "cancel" {
				if err != context.Canceled || len(escaped) != 0 || d.HoldingStats().DroppedPackets != 1 {
					t.Fatal(err, escaped, d.HoldingStats())
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if mode == "send" && string(sent) != string([]byte{1, 2}) {
				t.Fatal(sent)
			}
			if mode == "expiry" && (string(sent) != string([]byte{1}) || string(escaped) != string([]byte{2})) {
				t.Fatal(sent, escaped)
			}
			if mode == "budget" && string(sent) != string([]byte{1}) {
				t.Fatal(sent)
			}
			if reopened != nil && reopened[0] != 0 {
				t.Fatal("plaintext retained")
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil {
				t.Fatal(state, err)
			}
		})
	}
}
