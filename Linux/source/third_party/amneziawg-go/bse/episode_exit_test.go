// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEpisodePrepaidExit(t *testing.T) {
	for _, outcome := range []string{"send", "bind_error", "denied", "unfunded"} {
		t.Run(outcome, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 3, func() time.Time { return now }, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Cancel()
			held, err := e.holdPackets([][]byte{{42}}, time.Millisecond, nil)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(500 * time.Microsecond)
			packets, err := held.Take()
			if err != nil {
				t.Fatal(err)
			}
			cost := uint64(3)
			if outcome == "unfunded" {
				cost++
			}
			denied := errors.New("denied")
			calls := 0
			err = e.SubmitExit(cost, func() error {
				if outcome == "denied" {
					return denied
				}
				return nil
			}, func() error {
				calls++
				if len(packets) != 1 || packets[0][0] != 42 {
					t.Fatal("payload ownership")
				}
				if outcome == "bind_error" {
					return denied
				}
				return nil
			})
			if outcome == "send" && err != nil {
				t.Fatal(err)
			}
			if outcome != "send" && err == nil {
				t.Fatal("failure hidden")
			}
			sent := outcome == "send" || outcome == "bind_error"
			if sent && calls != 1 || !sent && calls != 0 {
				t.Fatal("send count", calls)
			}
			if outcome == "unfunded" {
				if _, _, _, active := e.Due(); !active {
					t.Fatal("overpriced attempt destroyed funded episode")
				}
				e.Cancel()
			}
			if err := e.SubmitExit(0, nil, func() error { t.Fatal("replayed exit"); return nil }); err == nil {
				t.Fatal("closed grant accepted")
			}
			state, err := d.State(now)
			want := uint64(2955)
			if sent {
				want -= 300
			}
			if err != nil || state.TokenHundredths != want || state.ReservedHundredths != 0 {
				t.Fatal(state, want, err)
			}
		})
	}
}

func TestEpisodeConcurrentExitSingleUse(t *testing.T) {
	for i := 0; i < 100; i++ {
		now := time.Unix(100, 0)
		d, _ := NewSendDomain(1000, now.Add(-time.Second))
		e, err := d.admitEpisode(admissionEpisode(), 0, 3, func() time.Time { return now }, nil)
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		var wg sync.WaitGroup
		for j := 0; j < 2; j++ {
			wg.Add(1)
			go func() { defer wg.Done(); _ = e.SubmitExit(3, nil, func() error { calls.Add(1); return nil }) }()
		}
		wg.Wait()
		state, err := d.State(now)
		if err != nil || calls.Load() != 1 || state.TokenHundredths != 2700 || state.ReservedHundredths != 0 {
			t.Fatal("duplicate/uncharged exit", calls.Load(), state, err)
		}
	}
}
