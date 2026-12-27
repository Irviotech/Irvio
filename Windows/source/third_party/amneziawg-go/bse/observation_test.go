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

func TestDomainObservationDoesNotAdvanceLedger(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := NewSendDomain(1000, now)
	if err != nil {
		t.Fatal(err)
	}
	r, err := d.budget.Reserve(10, now.Add(300*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer d.budget.Release(r)
	if err := d.budget.Spend(r, 4, now.Add(300*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	want := BudgetObservation{State: BudgetState{CapacityBytesPerSecond: 1000, TokenHundredths: 2600, ReservedHundredths: 600, Epoch: 1}, Accounting: BudgetAccounting{SpentHundredths: 400}}
	before := d.budget.last
	for i := 0; i < 100; i++ {
		if got := d.Observation(); got != want {
			t.Fatalf("got %+v want %+v", got, want)
		}
	}
	if d.budget.last != before {
		t.Fatal("observation advanced time")
	}
}

func TestDomainObservationHoldingAtAccountingTime(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, now.Add(-time.Second))
	r, err := d.budget.Reserve(10, now)
	if err != nil {
		t.Fatal(err)
	}
	defer d.budget.Release(r)
	if err := d.budget.BeginHolding(r, now.Add(time.Millisecond), now); err != nil {
		t.Fatal(err)
	}
	before := d.Observation()
	if !before.HoldingAtAccountingTime || before.HoldingRemainingNanoseconds != uint64(time.Millisecond) {
		t.Fatal(before)
	}
	for i := 0; i < 100; i++ {
		if d.Observation() != before {
			t.Fatal("observation advanced holding")
		}
	}
	if _, err := d.budget.State(now.Add(250 * time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	got := d.Observation()
	if !got.HoldingAtAccountingTime || got.HoldingRemainingNanoseconds != uint64(750*time.Microsecond) || got.Accounting.HoldingHundredths != 25 {
		t.Fatal(got)
	}
	if err := d.budget.EndHolding(now.Add(500 * time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	got = d.Observation()
	if got.HoldingAtAccountingTime || got.HoldingRemainingNanoseconds != 0 || got.Accounting.HoldingHundredths != 50 {
		t.Fatal(got)
	}
}
