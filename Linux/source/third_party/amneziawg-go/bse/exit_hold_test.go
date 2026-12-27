// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestExitHoldOwnership(t *testing.T) {
	for _, reason := range []string{"expiry", "displaced", "cancel", "epoch"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Cancel()
			h, err := e.holdPacketsMode([][]byte{{42}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Millisecond)
			want := uint64(2610)
			if reason == "displaced" {
				now = now.Add(-500 * time.Microsecond)
				if err := d.transmit(5, clock, func() error { return nil }); err != nil {
					t.Fatal(err)
				}
				want = 2155
			} else {
				if _, err := h.Take(); err != ErrHoldDeadline {
					t.Fatal(err)
				}
			}
			if d.exitHeld != h || len(h.exitPackets) != 1 {
				t.Fatal("exit handoff lost")
			}
			if stats := d.HoldingStats(); stats.DroppedPackets != 0 || stats.ReadyForExitPackets != 1 {
				t.Fatal(stats)
			}
			other, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 0, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.holdPackets([][]byte{{7}}, time.Millisecond, nil); err == nil {
				t.Fatal("pending exit allowed another held batch")
			}
			other.Cancel()
			if reason == "cancel" || reason == "epoch" {
				if reason == "cancel" {
					e.Cancel()
				} else {
					if err := d.Reconfigure(2000, now); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := h.TakeExit(); err == nil {
					t.Fatal("cancelled exit transferred")
				}
				if d.exitHeld != nil || h.exitPackets != nil || d.HoldingStats().DroppedPackets != 1 {
					t.Fatal("cancel retained payload")
				}
				return
			}
			packets, err := h.TakeExit()
			if err != nil || len(packets) != 1 || packets[0][0] != 42 {
				t.Fatal(packets, err)
			}
			if _, err := h.TakeExit(); err == nil {
				t.Fatal("duplicate transfer")
			}
			if err := e.SubmitExit(3, nil, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			state, err := d.State(now)
			if err != nil || state.TokenHundredths != want || state.ReservedHundredths != 0 {
				t.Fatal(state, want, err)
			}
		})
	}
}

func TestExitHoldTransferCancellationRace(t *testing.T) {
	for i := 0; i < 100; i++ {
		now := time.Unix(100, 0)
		d, _ := NewSendDomain(1000, now.Add(-time.Second))
		e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 3, func() time.Time { return now }, nil)
		if err != nil {
			t.Fatal(err)
		}
		h, err := e.holdPacketsMode([][]byte{{42}}, time.Millisecond, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Millisecond)
		if _, err := h.Take(); err != ErrHoldDeadline {
			t.Fatal(err)
		}
		var packets [][]byte
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); packets, _ = h.TakeExit() }()
		go func() { defer wg.Done(); _ = e.Cancel() }()
		go func() { defer wg.Done(); _ = d.Reconfigure(2000, now) }()
		wg.Wait()
		stats := d.HoldingStats()
		if stats.TransferredPackets+stats.DroppedPackets != 1 || d.exitHeld != nil {
			t.Fatal("ownership race", stats)
		}
		if len(packets) > 0 && packets[0][0] != 42 {
			t.Fatal("cleanup cleared transferred memory")
		}
		state, err := d.State(now)
		if err != nil || state.ReservedHundredths != 0 {
			t.Fatal(state, err)
		}
	}
}

func TestExitHoldWorkerDeadline(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		now := time.Now()
		d, _ := NewSendDomain(1000000, now.Add(-time.Second))
		proposal := Episode{mode: Active, maxHold: time.Millisecond, slots: []Slot{{500 * time.Millisecond, 100}}}
		e, err := d.AdmitEpisode(proposal, time.Millisecond, 3)
		if err != nil {
			t.Fatal(err)
		}
		h, err := e.HoldPacketsWithExit([][]byte{{42}}, time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-h.Done():
		case <-time.After(time.Second):
			t.Fatal("expiry did not wake owner")
		}
		ctx, cancel := context.WithCancel(context.Background())
		if cancelled {
			cancel()
		}
		calls := 0
		var transferred []byte
		err = e.RunHeldWithExit(ctx, h, func(context.Context, Slot, [][]byte) (PreparedSlot, error) {
			t.Fatal("expired batch prepared as scheduled")
			return PreparedSlot{}, nil
		}, func(_ context.Context, packets [][]byte) error {
			calls++
			transferred = packets[0]
			if transferred[0] != 42 {
				t.Fatal("payload lost")
			}
			return e.SubmitExit(3, nil, func() error { return nil })
		})
		cancel()
		if cancelled && (err == nil || calls != 0) || !cancelled && (err != nil || calls != 1) {
			t.Fatal("worker result", calls, err)
		}
		if len(transferred) > 0 && transferred[0] != 0 {
			t.Fatal("plaintext not cleared")
		}
		if d.exitHeld != nil {
			t.Fatal("pending exit leaked")
		}
		state, err := d.StateNow()
		if err != nil || state.ReservedHundredths != 0 {
			t.Fatal(state, err)
		}
	}
}
