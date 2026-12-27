// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"sync"
	"testing"
	"time"
)

func TestPacketHoldPaidOwnership(t *testing.T) {
	for _, mode := range []string{"take", "cancel", "send", "epoch", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			clock := func() time.Time { return now }
			e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 0, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			input := []byte{42}
			h, err := e.holdPackets([][]byte{input}, time.Millisecond, nil)
			if err != nil {
				t.Fatal(err)
			}
			input[0] = 7
			if _, err := e.holdPackets([][]byte{{1}}, time.Millisecond, nil); err == nil {
				t.Fatal("overlapping union hold")
			}
			copy := *h
			if _, err := copy.Take(); err == nil {
				t.Fatal("copied owner accepted")
			}
			now = now.Add(500 * time.Microsecond)
			want := uint64(2955)
			switch mode {
			case "take":
				if err := d.Reconfigure(1000, now); err != nil {
					t.Fatal(err)
				}
				packets, err := h.Take()
				if err != nil || len(packets) != 1 || packets[0][0] != 42 {
					t.Fatal(packets, err)
				}
			case "cancel":
				if err := e.Cancel(); err != nil {
					t.Fatal(err)
				}
			case "send":
				if err := d.transmit(5, clock, func() error { return nil }); err != nil {
					t.Fatal(err)
				}
				want -= 500
			case "epoch":
				if err := d.Reconfigure(2000, now); err != nil {
					t.Fatal(err)
				}
			case "expiry":
				now = now.Add(500 * time.Microsecond)
				if _, err := h.Take(); err != ErrHoldDeadline {
					t.Fatal(err)
				}
				want = 2910
			}
			select {
			case <-h.Done():
			default:
				t.Fatal("hold ownership retained")
			}
			if err := e.Cancel(); err != nil {
				t.Fatal(err)
			}
			state, err := d.State(now)
			if err != nil || state.TokenHundredths != want || state.ReservedHundredths != 0 {
				t.Fatal(state, want, err)
			}
			stats := d.HoldingStats()
			age := uint64(500 * time.Microsecond)
			if mode == "expiry" {
				age = uint64(time.Millisecond)
			}
			if stats.QueueAgeSamples != 1 || stats.QueueAgeNanoseconds != age || stats.QueueAgeMaxNanoseconds != age || stats.QueueAgeUnavailable != 0 || stats.QueueAgeOverflow || len(h.enqueued) != 0 {
				t.Fatal("holding queue age or metadata cleanup", stats, h.enqueued)
			}
			if mode == "take" {
				if stats.TransferredPackets != 1 || stats.DroppedPackets != 0 {
					t.Fatal(stats)
				}
			} else if stats.DroppedPackets != 1 {
				t.Fatal(stats)
			}
		})
	}
}

func TestPacketHoldLimitsAndIndependentTimer(t *testing.T) {
	d, _ := NewSendDomain(1000, time.Now().Add(-time.Second))
	proposal := admissionEpisode()
	// Test the one-millisecond hold timer independently of episode expiry and OS scheduling.
	proposal.slots = []Slot{{500 * time.Millisecond, 5}}
	e, err := d.AdmitEpisode(proposal, time.Millisecond, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Cancel()
	if _, err := e.HoldPackets([][]byte{{1}}, 2*time.Millisecond); err == nil {
		t.Fatal("unfunded hold accepted")
	}
	if _, err := e.HoldPackets([][]byte{make([]byte, 65536)}, time.Millisecond); err == nil {
		t.Fatal("oversized packet")
	}
	h, err := e.HoldPackets([][]byte{{1}}, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.Done():
	case <-time.After(time.Second):
		t.Fatal("no independent expiry")
	}
	if _, err := h.Take(); err == nil {
		t.Fatal("expired packet returned")
	}
	if stats := d.HoldingStats(); stats.DroppedPackets != 1 || stats.ExpiredBatches != 1 {
		t.Fatal(stats)
	}
}

func TestPacketHoldConcurrentTransferAndCancellation(t *testing.T) {
	for i := 0; i < 100; i++ {
		now := time.Unix(100, 0)
		d, _ := NewSendDomain(1000, now.Add(-time.Second))
		e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 0, func() time.Time { return now }, nil)
		if err != nil {
			t.Fatal(err)
		}
		h, err := e.holdPackets([][]byte{{42}}, time.Millisecond, nil)
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(500 * time.Microsecond)
		var packets [][]byte
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); packets, _ = h.Take() }()
		go func() {
			defer wg.Done()
			if err := e.Cancel(); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if err := d.Reconfigure(2000, now); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		if len(packets) > 0 && packets[0][0] != 42 {
			t.Fatal("transferred buffer erased")
		}
		stats := d.HoldingStats()
		if stats.TransferredPackets+stats.DroppedPackets != 1 {
			t.Fatal("double ownership", stats)
		}
		state, err := d.State(now)
		if err != nil || state.TokenHundredths != 2955 || state.ReservedHundredths != 0 {
			t.Fatal(state, err)
		}
	}
}
