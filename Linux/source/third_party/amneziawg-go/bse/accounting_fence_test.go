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

func TestUnfencedCaptureBoundaryCharacterization(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(1_000_000, now.Add(-time.Second))
	var captured uint64
	if err := d.transmit(256, func() time.Time { return now }, func() error { captured += 256; return nil }); err != nil {
		t.Fatal(err)
	}
	before := d.Accounting()
	after := d.Accounting()
	if captured*100-(after.SpentHundredths-before.SpentHundredths) != 25600 {
		t.Fatal("unfenced interleaving not reproduced")
	}
}

func TestAccountingBoundaryDoesNotAdvanceBudget(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := newSendDomainClock(1000, func() (time.Time, error) { return now, nil })
	now = now.Add(time.Hour)
	called := false
	got := d.ObserveAccounting(func() {
		called = true
		if d.mu.TryLock() {
			d.mu.Unlock()
			t.Error("capture boundary not fenced")
		}
	})
	if !called || got != (BudgetAccounting{}) || d.budget.tokens != 0 || !d.budget.last.Equal(time.Unix(100, 0)) {
		t.Fatal("observation mutated budget")
	}
}

func TestAccountingBoundaryMatchesConcurrentSendCapture(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(1_000_000, now.Add(-time.Second))
	active := false
	var captured uint64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 1000; j++ {
				if err := d.transmit(1, func() time.Time { return now }, func() error {
					if active {
						captured++
					}
					return nil
				}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	close(start)
	before := d.ObserveAccounting(func() { active = true })
	if err := d.transmit(1, func() time.Time { return now }, func() error {
		if active {
			captured++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after := d.ObserveAccounting(func() { active = false })
	wg.Wait()
	if after.SpentHundredths-before.SpentHundredths != captured*100 {
		t.Fatal(before, after, captured)
	}
	if captured == 0 || d.Accounting().SpentHundredths != 800100 {
		t.Fatal("concurrent sends lost")
	}
}
