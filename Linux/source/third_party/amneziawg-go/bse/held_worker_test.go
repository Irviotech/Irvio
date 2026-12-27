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

func TestHeldWorkerPaidReplacement(t *testing.T) {
	for _, mode := range []string{"success", "expiry", "cancel", "prepare-error", "admit-error", "cancel-after-take", "epoch-after-take", "size-error", "nil-send", "send-error"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots[0].After = 500 * time.Microsecond
			clock := func() time.Time { return now }
			e, err := d.admitEpisode(plan, time.Millisecond, 0, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.holdPackets([][]byte{{42}}, time.Millisecond, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, sends, releases := 0, 0, 0
			var saved []byte
			err = e.runHeld(ctx, h, func(_ context.Context, s Slot, packets [][]byte) (PreparedSlot, error) {
				calls++
				if calls == 1 {
					if len(packets) != 1 || packets[0][0] != 42 {
						t.Fatal("useful replacement")
					}
					saved = packets[0]
				} else if len(packets) != 0 {
					t.Fatal("useful replay")
				}
				p := PreparedSlot{OuterBytes: s.OuterBytes, Release: func() { releases++ }, Send: func() error { sends++; return nil }}
				switch mode {
				case "prepare-error":
					return p, ErrSchedule
				case "admit-error":
					p.Admit = func() error { return ErrSchedule }
				case "cancel-after-take":
					cancel()
				case "epoch-after-take":
					if err := d.Reconfigure(2000, now); err != nil {
						t.Fatal(err)
					}
				case "size-error":
					p.OuterBytes++
				case "nil-send":
					p.Send = nil
				case "send-error":
					p.Send = func() error { sends++; return ErrSchedule }
				}
				if calls == 1 {
					p.CoreCredit = 5
				}
				return p, nil
			}, clock, func(ctx context.Context, _ <-chan struct{}, _ <-chan struct{}, due time.Time) error {
				now = due
				if mode == "expiry" {
					now = now.Add(time.Millisecond)
				}
				if mode == "cancel" {
					cancel()
					return ctx.Err()
				}
				return nil
			})
			if (err == nil) != (mode == "success") {
				t.Fatal(mode, err)
			}
			if saved != nil && saved[0] != 0 {
				t.Fatal("owned input retained")
			}
			if releases != calls {
				t.Fatal("cleanup", calls, releases)
			}
			if mode == "success" && (calls != 2 || sends != 2) {
				t.Fatal(calls, sends)
			}
			if mode != "success" && mode != "send-error" && sends != 0 {
				t.Fatal("send after failure")
			}
			if mode == "send-error" && sends != 1 {
				t.Fatal("failed send replayed", sends)
			}
			wantDrops := uint64(0)
			if saved != nil && sends == 0 {
				wantDrops = 1
			}
			if stats := d.HoldingStats(); stats.DroppedBeforeSendPackets != wantDrops {
				t.Fatal("late drop accounting", stats, wantDrops)
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 {
				t.Fatal(state, err)
			}
			if mode == "success" && state.TokenHundredths != 2470 {
				t.Fatal("Q and single byte charge", state)
			}
		})
	}
}
