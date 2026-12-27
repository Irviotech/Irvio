// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReservationGrowthUsesOnlyAvailableCredit(t *testing.T) {
	now := time.Unix(100, 0)
	b, _ := NewBudget(10000, now.Add(-time.Second))
	r, err := b.Reserve(100, now)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := b.State(now)
	if err := b.GrowReservation(r, 150, now); err != nil {
		t.Fatal(err)
	}
	after, _ := b.State(now)
	if after.TokenHundredths != before.TokenHundredths || after.ReservedHundredths != 25000 || r.remaining != 25000 {
		t.Fatal("growth minted credit or lost ownership", before, after)
	}
	for _, amount := range []uint64{51, ^uint64(0)} {
		if err := b.GrowReservation(r, amount, now); err != ErrBudget {
			t.Fatal("overgrowth accepted", amount, err)
		}
		state, _ := b.State(now)
		if state != after || r.remaining != 25000 {
			t.Fatal("rejection changed permission", state)
		}
	}
	if err := b.Spend(r, 250, now); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(r); err != nil {
		t.Fatal(err)
	}
	state, _ := b.State(now)
	if state.TokenHundredths != 5000 || state.ReservedHundredths != 0 {
		t.Fatal(state)
	}
}

func TestReservationGrowthFencing(t *testing.T) {
	for _, mode := range []string{"copied", "foreign", "released", "epoch", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			b, _ := NewBudget(10000, now.Add(-time.Second))
			r, _ := b.Reserve(100, now)
			at, want := now, ErrReservation
			switch mode {
			case "copied":
				copy := *r
				r = &copy
			case "foreign":
				other, _ := NewBudget(10000, now.Add(-time.Second))
				r, _ = other.Reserve(100, now)
			case "released":
				if err := b.Release(r); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				if err := b.Reconfigure(20000, now); err != nil {
					t.Fatal(err)
				}
			case "rollback":
				at, want = now.Add(-time.Nanosecond), ErrBudgetTime
			}
			before, _ := b.State(now)
			if err := b.GrowReservation(r, 10, at); err != want {
				t.Fatal(err, want)
			}
			after, _ := b.State(now)
			if before != after {
				t.Fatal("failed growth changed budget", before, after)
			}
		})
	}
}

func TestReservationGrowthKeepsHoldingDeadline(t *testing.T) {
	now := time.Unix(100, 0)
	b, _ := NewBudget(10000, now.Add(-time.Second))
	r, _ := b.Reserve(100, now)
	until := now.Add(time.Millisecond)
	if err := b.BeginHolding(r, until, now); err != nil {
		t.Fatal(err)
	}
	if err := b.GrowReservation(r, 50, now.Add(500*time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	if deadline, active := b.HoldingDeadline(); !active || deadline != until {
		t.Fatal("deadline extended", deadline, active)
	}
	state, err := b.State(now.Add(500 * time.Microsecond))
	if err != nil || state.ReservedHundredths != 14500 || r.remaining != 14500 || state.TokenHundredths != 29550 {
		t.Fatal("growth failed to account elapsed Q", state, err)
	}
	if err := b.GrowReservation(r, 50, until); err != ErrHoldDeadline {
		t.Fatal("expired holding accepted growth", err)
	}
	if r.remaining != 14000 {
		t.Fatal("expiry created permission", r.remaining)
	}
	if err := b.Release(r); err != nil {
		t.Fatal(err)
	}
}

func TestReservationGrowthConcurrentCap(t *testing.T) {
	now := time.Unix(100, 0)
	b, _ := NewBudget(10000, now.Add(-time.Second))
	r, _ := b.Reserve(0, now)
	var wg sync.WaitGroup
	var accepted atomic.Uint64
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := b.GrowReservation(r, 10, now); err == nil {
				accepted.Add(1)
			} else if err != ErrBudget {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	state, _ := b.State(now)
	if accepted.Load() != 30 || state.ReservedHundredths != state.TokenHundredths || r.remaining != 30000 {
		t.Fatal(accepted.Load(), state)
	}
	if err := b.Release(r); err != nil {
		t.Fatal(err)
	}
	state, _ = b.State(now)
	if state.ReservedHundredths != 0 || state.TokenHundredths != 30000 {
		t.Fatal("release minted credit", state)
	}
}
