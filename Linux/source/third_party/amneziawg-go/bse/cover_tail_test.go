// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestProgressiveCoverTailExpiry(t *testing.T) {
	for _, mode := range []string{"watchdog", "late-slot", "cancel", "episode-cancel", "send-error", "cover-send-error", "partial"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Unix(100, 0)
			now := start
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, start.Add(-time.Second))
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
			counts := []int{3, 0, 0}
			if mode == "partial" {
				counts = []int{1, 2, 0}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sent, escaped, calls := 0, 0, 0
			bindFailure := errors.New("failed bind")
			err = e.runProgressiveHeld(ctx, h, counts, func(_ context.Context, slot Slot, packets [][]byte) (PreparedSlot, error) {
				calls++
				return PreparedSlot{OuterBytes: slot.OuterBytes, Send: func() error {
					if mode == "send-error" {
						return bindFailure
					}
					if mode == "cover-send-error" && len(packets) == 0 {
						return bindFailure
					}
					sent += len(packets)
					return nil
				}}, nil
			}, func(_ context.Context, packets [][]byte) error {
				escaped += len(packets)
				return e.SubmitExit(1, nil, func() error { return nil })
			}, clock, func(ctx context.Context, _, _ <-chan struct{}, due time.Time) error {
				now = due
				if calls == 0 {
					return nil
				}
				if mode == "cancel" {
					cancel()
					return ctx.Err()
				}
				if mode == "episode-cancel" {
					_ = e.Cancel()
					e.expire()
					return ErrReservation
				}
				if mode == "cover-send-error" {
					return nil
				}
				now = start.Add(4 * time.Millisecond)
				if mode != "late-slot" {
					e.expire()
					return ErrReservation
				}
				return nil
			})
			switch mode {
			case "watchdog", "late-slot":
				if !errors.Is(err, ErrCoverTailExpired) || sent != 3 || escaped != 0 {
					t.Fatal("unclassified cover-only expiry", err, sent, escaped)
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) || sent != 3 {
					t.Fatal("cancel masked", err, sent)
				}
			case "send-error":
				if !errors.Is(err, bindFailure) || sent != 0 || escaped != 0 {
					t.Fatal("failed send masked or retried", err, sent, escaped)
				}
			case "cover-send-error":
				if !errors.Is(err, bindFailure) || sent != 3 || escaped != 0 {
					t.Fatal("failed cover send masked", err, sent, escaped)
				}
			case "episode-cancel":
				if !errors.Is(err, ErrReservation) || sent != 3 {
					t.Fatal("explicit episode cancellation masked", err, sent)
				}
			case "partial":
				if err != nil || sent != 1 || escaped != 2 {
					t.Fatal("partial batch not rescued", err, sent, escaped)
				}
			}
			state, stateErr := d.State(now)
			if stateErr != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil || d.HoldingStats().DroppedPackets != 0 {
				t.Fatal("residue or dropped packets", state, stateErr, d.HoldingStats())
			}
		})
	}
}
