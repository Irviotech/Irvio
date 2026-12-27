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

func TestBudgetZeroAndReservationRefill(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	if _, e := b.Reserve(1, now); e != ErrBudget {
		t.Fatal(e)
	}
	later := now.Add(time.Second)
	r, e := b.Reserve(300, later)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.Reserve(1, later.Add(time.Second)); e != ErrBudget {
		t.Fatal("reservation minted credit", e)
	}
	if e = b.Spend(r, 100, later.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if e = b.Release(r); e != nil {
		t.Fatal(e)
	}
	s, _ := b.State(later.Add(time.Second))
	if s.TokenHundredths != 20000 || s.ReservedHundredths != 0 {
		t.Fatal(s)
	}
	if e = b.Release(r); e != ErrReservation {
		t.Fatal("double release", e)
	}
}

func TestBudgetCapacityEpoch(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	now = now.Add(time.Second)
	r, _ := b.Reserve(100, now)
	if e := b.Reconfigure(20000, now); e != nil {
		t.Fatal(e)
	}
	s, _ := b.State(now)
	if s.TokenHundredths != 30000 || s.ReservedHundredths != 0 {
		t.Fatal("increase created tokens", s)
	}
	if e := b.Spend(r, 1, now); e != ErrReservation {
		t.Fatal("old epoch accepted", e)
	}
	b.Reconfigure(1000, now)
	s, _ = b.State(now)
	if s.TokenHundredths != 3000 {
		t.Fatal("decrease failed clamp", s)
	}
}

func TestReservationCannotBeCopiedOrTransferred(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	other, _ := NewBudget(10000, now)
	now = now.Add(time.Second)
	r, _ := b.Reserve(300, now)
	copied := *r
	if e := b.Spend(&copied, 300, now); e != ErrReservation {
		t.Fatal("copied permission accepted", e)
	}
	if e := other.Spend(r, 300, now); e != ErrReservation {
		t.Fatal("foreign permission accepted", e)
	}
	if e := b.Spend(r, 300, now); e != nil {
		t.Fatal(e)
	}
	if e := b.Spend(r, 1, now); e != ErrReservation {
		t.Fatal("overspend", e)
	}
	if e := b.Release(&copied); e != ErrReservation {
		t.Fatal("copied release", e)
	}
	if e := b.Release(r); e != nil {
		t.Fatal(e)
	}
}

func TestBudgetConcurrentReservations(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	now = now.Add(time.Second)
	var wg sync.WaitGroup
	results := make(chan *Reservation, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := b.Reserve(10, now)
			if e == nil {
				results <- r
			}
		}()
	}
	wg.Wait()
	close(results)
	count := 0
	for r := range results {
		count++
		if e := b.Spend(r, 10, now); e != nil {
			t.Fatal(e)
		}
		b.Release(r)
	}
	if count != 30 {
		t.Fatal(count)
	}
	s, _ := b.State(now)
	if s.TokenHundredths != 0 || s.ReservedHundredths != 0 {
		t.Fatal(s)
	}
}

func TestBudgetFractionalAndOverflow(t *testing.T) {
	now := time.Unix(1, 0)
	a, _ := NewBudget(37, now)
	b, _ := NewBudget(37, now)
	for i := 1; i <= 100; i++ {
		a.State(now.Add(time.Duration(i) * time.Millisecond))
	}
	sa, _ := a.State(now.Add(100 * time.Millisecond))
	sb, _ := b.State(now.Add(100 * time.Millisecond))
	if sa != sb || sa.TokenHundredths != 37 {
		t.Fatal(sa, sb)
	}
	large, _ := NewBudget(maxCapacity, now)
	s, e := large.State(now.Add(299 * time.Millisecond))
	if e != nil || s.TokenHundredths != 299*maxCapacity/100 {
		t.Fatal(s, e)
	}
	if _, e = large.Reserve(^uint64(0), now.Add(299*time.Millisecond)); e != ErrBudget {
		t.Fatal(e)
	}
	if _, e = large.State(now); e != ErrBudgetTime {
		t.Fatal("clock rollback", e)
	}
}

func TestBudgetSlidingWindowBound(t *testing.T) {
	now := time.Unix(1, 0)
	b, _ := NewBudget(10000, now)
	const step = time.Millisecond
	spent := make([]uint64, 3001)
	for i := 1; i < len(spent); i++ {
		tick := now.Add(time.Duration(i) * step)
		if r, e := b.Reserve(7, tick); e == nil {
			if e = b.Spend(r, 7, tick); e != nil {
				t.Fatal(e)
			}
			b.Release(r)
			spent[i] = 7
		}
		spent[i] += spent[i-1]
		for width := 1; width <= i; width++ {
			cost := spent[i] - spent[i-width]
			bound := uint64(width) + 300
			if cost > bound {
				t.Fatalf("window %d cost %d bound %d", width, cost, bound)
			}
		}
	}
	if DefenseCost(388, 480) != 0 || DefenseCost(1480, 1460) != 20 {
		t.Fatal("defense credit")
	}
}
