// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"testing"
	"time"
)

func TestRetryDelayExactAdmission(t *testing.T) {
	start := time.Unix(100, 0)
	for _, capacity := range []uint64{34, 1000, 1000000, maxCapacity} {
		for _, cost := range []uint64{1, 3 * capacity / budgetScale} {
			b, _ := NewBudget(capacity, start)
			delay, err := b.RetryDelay(cost, start)
			if err != nil || delay <= 0 || delay > 300*time.Millisecond {
				t.Fatalf("capacity=%d cost=%d delay=%s err=%v", capacity, cost, delay, err)
			}
			if _, err := b.Reserve(cost, start.Add(delay-time.Nanosecond)); !errors.Is(err, ErrBudget) {
				t.Fatalf("early admission: %v", err)
			}
			remaining, err := b.RetryDelay(cost, start.Add(delay-time.Nanosecond))
			if err != nil || remaining != time.Nanosecond {
				t.Fatalf("fractional refill lost: %s %v", remaining, err)
			}
			if _, err := b.Reserve(cost, start.Add(delay)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRetryDelayReservationsAndImpossibleCosts(t *testing.T) {
	start := time.Unix(100, 0)
	b, _ := NewBudget(1000, start)
	now := start.Add(time.Second)
	r, _ := b.Reserve(30, now)
	if _, err := b.RetryDelay(1, now); !errors.Is(err, ErrBudget) {
		t.Fatal("refill cannot replace reserved capacity", err)
	}
	b.Release(r)
	if delay, err := b.RetryDelay(30, now); delay != 0 || err != nil {
		t.Fatal(delay, err)
	}
	for _, cost := range []uint64{31, ^uint64(0)} {
		if _, err := b.RetryDelay(cost, now); !errors.Is(err, ErrBudget) {
			t.Fatal("impossible cost", cost, err)
		}
	}
	if _, err := b.RetryDelay(1, start); !errors.Is(err, ErrBudgetTime) {
		t.Fatal("backwards clock", err)
	}
}

func TestSendDomainRetryDelayDoesNotGrantCredit(t *testing.T) {
	start := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, start)
	if delay, err := d.RetryDelay(1, start); err != nil || delay != 10*time.Millisecond {
		t.Fatal(delay, err)
	}
	called := false
	if err := d.transmit(1, func() time.Time { return start }, func() error { called = true; return nil }); !errors.Is(err, ErrBudget) || called {
		t.Fatal("advisory delay authorized an early send", err)
	}
	now := start.Add(10 * time.Millisecond)
	if err := d.transmit(1, func() time.Time { return now }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if delay, err := d.RetryDelay(1, now); err != nil || delay != 10*time.Millisecond {
		t.Fatal("spent tokens reused", delay, err)
	}
}

func TestSendDomainRetryErrorOnlyBeforeAdmission(t *testing.T) {
	start := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, start)
	send := func() error { t.Fatal("premature submit"); return nil }
	var retry *RetryError
	err := d.transmit(1, func() time.Time { return start }, send)
	if !errors.Is(err, ErrBudget) || !errors.As(err, &retry) || retry.Delay != 10*time.Millisecond {
		t.Fatal("missing retry information", err)
	}
	err = d.transmit(31, func() time.Time { return start }, send)
	if errors.As(err, &retry) {
		t.Fatal("impossible operation scheduled for retry")
	}
	now := start.Add(time.Second)
	err = d.transmit(1, func() time.Time { return now }, func() error { return ErrBudget })
	if err != ErrBudget || errors.As(err, &retry) {
		t.Fatal("Bind failure misclassified", err)
	}
	s, _ := d.State(now)
	if s.TokenHundredths != 2900 {
		t.Fatal("failed submit was refunded", s)
	}
}
