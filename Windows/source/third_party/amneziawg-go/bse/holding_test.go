// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"testing"
	"time"
)

func TestHoldingCannotRefillEmptyQueue(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	now = now.Add(time.Second)
	r, _ := b.Reserve(100, now)
	if e := b.BeginHolding(r, now.Add(10*time.Millisecond), now); e != nil {
		t.Fatal(e)
	}
	if e := b.Release(r); e != ErrReservation {
		t.Fatal("released live hold", e)
	}
	if e := b.Spend(r, 1, now); e != ErrReservation {
		t.Fatal("spent live hold", e)
	}
	s, e := b.State(now.Add(5 * time.Millisecond))
	if e != nil || s.TokenHundredths != 25500 || s.ReservedHundredths != 5000 {
		t.Fatal(s, e)
	}
	if e = b.EndHolding(now.Add(10 * time.Millisecond)); e != ErrHoldDeadline {
		t.Fatal(e)
	}
	s, e = b.State(now.Add(10 * time.Millisecond))
	if e != nil || s.TokenHundredths != 21000 || s.ReservedHundredths != 0 {
		t.Fatal(s, e)
	}
	b.Release(r)
}

func TestHoldingAdmissionAndDeadline(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	now = now.Add(time.Second)
	r, _ := b.Reserve(10, now)
	if e := b.BeginHolding(r, now.Add(2*time.Millisecond), now); e != ErrBudget {
		t.Fatal("unpaid hold", e)
	}
	if e := b.BeginHolding(r, now.Add(time.Millisecond), now); e != nil {
		t.Fatal(e)
	}
	if deadline, ok := b.HoldingDeadline(); !ok || !deadline.Equal(now.Add(time.Millisecond)) {
		t.Fatal(deadline, ok)
	}
	if _, e := b.Reserve(1, now.Add(2*time.Millisecond)); e != ErrHoldDeadline {
		t.Fatal("late timer hidden", e)
	}
	if _, ok := b.HoldingDeadline(); ok {
		t.Fatal("hold exceeded deadline")
	}
	if e := b.Release(r); e != nil {
		t.Fatal(e)
	}
}

func TestHoldingRoundingIndependentOfUpdates(t *testing.T) {
	now := time.Unix(1, 0)
	a, _ := NewBudget(12345, now)
	b, _ := NewBudget(12345, now)
	now = now.Add(time.Second)
	for _, domain := range []*Budget{a, b} {
		r, _ := domain.Reserve(100, now)
		if e := domain.BeginHolding(r, now.Add(8*time.Millisecond), now); e != nil {
			t.Fatal(e)
		}
	}
	for i := 1; i <= 70; i++ {
		if _, e := a.State(now.Add(time.Duration(i) * 100 * time.Microsecond)); e != nil {
			t.Fatal(e)
		}
	}
	a.EndHolding(now.Add(7 * time.Millisecond))
	b.EndHolding(now.Add(7 * time.Millisecond))
	sa, _ := a.State(now.Add(7 * time.Millisecond))
	sb, _ := b.State(now.Add(7 * time.Millisecond))
	if sa != sb {
		t.Fatal(sa, sb)
	}
}

func TestHoldingStopsOnOccupancyAndCapacityChange(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	now = now.Add(time.Second)
	r, _ := b.Reserve(100, now)
	b.BeginHolding(r, now.Add(10*time.Millisecond), now)
	if e := b.EndHolding(now.Add(time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	b.Release(r)
	s, _ := b.State(now.Add(2 * time.Millisecond))
	if s.TokenHundredths != 29200 {
		t.Fatal(s)
	}
	r, _ = b.Reserve(100, now.Add(2*time.Millisecond))
	b.BeginHolding(r, now.Add(10*time.Millisecond), now.Add(2*time.Millisecond))
	if e := b.Reconfigure(5000, now.Add(3*time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	if _, ok := b.HoldingDeadline(); ok {
		t.Fatal("stale hold after epoch change")
	}
	if e := b.Release(r); e != ErrReservation {
		t.Fatal(e)
	}
}

func TestCombinedEAndQWindows(t *testing.T) {
	start := time.Unix(1, 0)
	b, _ := NewBudget(10000, start)
	const step = 500 * time.Microsecond
	cost := make([]uint64, 2001)
	var active *Reservation
	for i := 1; i < len(cost); i++ {
		now := start.Add(time.Duration(i) * step)
		cost[i] = cost[i-1]
		if active != nil {
			if e := b.EndHolding(now); e != ErrHoldDeadline {
				t.Fatal(e)
			}
			cost[i] += 500
			if e := b.Release(active); e != nil {
				t.Fatal(e)
			}
			active = nil
		}
		if i%10 == 0 {
			if r, e := b.Reserve(7, now); e == nil {
				if e = b.Spend(r, 7, now); e != nil {
					t.Fatal(e)
				}
				b.Release(r)
				cost[i] += 700
			}
			if r, e := b.Reserve(5, now); e == nil {
				if e = b.BeginHolding(r, now.Add(step), now); e != nil {
					t.Fatal(e)
				}
				active = r
			}
		}
		for width := 1; width <= i; width++ {
			bound := uint64(width)*50 + 30000
			if spent := cost[i] - cost[i-width]; spent > bound {
				t.Fatalf("E+Q window=%d spent=%d bound=%d", width, spent, bound)
			}
		}
	}
}
