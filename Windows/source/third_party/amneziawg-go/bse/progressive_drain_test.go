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

func TestProgressiveRequestedExit(t *testing.T) {
	for _, mode := range []string{"before-worker", "prepared-prefix", "empty-tail", "cancel"} {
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
			if mode == "empty-tail" {
				counts = []int{2, 0}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err = e.startProgressiveHeld(ctx, h, counts,
				func(_ context.Context, slot Slot, packets [][]byte) (PreparedSlot, error) {
					if mode == "prepared-prefix" {
						if err := h.RequestProgressiveExit(); err != nil {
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
					return e.SubmitExit(1, nil, func() error {
						for _, packet := range packets {
							sent = append(sent, packet[0])
						}
						return nil
					})
				}, func(err error) { result = err }, clock,
				func(_ context.Context, _, _ <-chan struct{}, due time.Time) error {
					now = due
					if mode == "empty-tail" && len(sent) == 2 {
						if err := h.RequestProgressiveExit(); err != nil {
							t.Fatal(err)
						}
					}
					if e.drainRequested {
						return ErrHoldDeadline
					}
					return nil
				}, func(f func()) { run = f })
			if err != nil {
				t.Fatal(err)
			}
			if mode == "before-worker" || mode == "cancel" {
				if err := h.RequestProgressiveExit(); err != nil {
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
			} else if result != nil || string(sent) != string([]byte{1, 2}) {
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
