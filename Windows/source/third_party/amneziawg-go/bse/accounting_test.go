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

func TestDomainAccountingIncludesFailedSendAttempt(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(100000, now.Add(-time.Second))
	failed := errors.New("synthetic bind failure")
	if err := d.transmit(17, func() time.Time { return now }, func() error { return failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if got := d.Accounting(); got != (BudgetAccounting{SpentHundredths: 1700}) {
		t.Fatal(got)
	}
	state, err := d.State(now)
	if err != nil || state.ReservedHundredths != 0 {
		t.Fatal(state, err)
	}
}

func TestBudgetAccountingHoldingDeadline(t *testing.T) {
	now := time.Unix(100, 0)
	b, _ := NewBudget(100000, now.Add(-time.Second))
	r, err := b.Reserve(1000, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.BeginHolding(r, now.Add(time.Millisecond), now); err != nil {
		t.Fatal(err)
	}
	if err := b.EndHolding(now.Add(2 * time.Millisecond)); err != ErrHoldDeadline {
		t.Fatal(err)
	}
	if err := b.Release(r); err != nil {
		t.Fatal(err)
	}
	if got := b.Accounting(); got != (BudgetAccounting{HoldingHundredths: 10000}) {
		t.Fatal(got)
	}
}

func TestBudgetAccountingSeparatesBytesAndHolding(t *testing.T) {
	now := time.Unix(100, 0)
	b, _ := NewBudget(100000, now)
	if b.Accounting() != (BudgetAccounting{}) {
		t.Fatal("nonzero initial accounting")
	}
	now = now.Add(time.Second)
	r, err := b.Reserve(1000, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Spend(r, 100, now); err != nil {
		t.Fatal(err)
	}
	if err := b.BeginHolding(r, now.Add(time.Millisecond), now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(200 * time.Microsecond)
	if err := b.EndHolding(now); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(r); err != nil {
		t.Fatal(err)
	}
	want := BudgetAccounting{SpentHundredths: 10000, HoldingHundredths: 2000}
	if got := b.Accounting(); got != want {
		t.Fatal(got, want)
	}
	if err := b.Spend(r, 1, now); err == nil {
		t.Fatal("closed reservation spent")
	}
	if err := b.Reconfigure(200000, now); err != nil {
		t.Fatal(err)
	}
	if got := b.Accounting(); got != want {
		t.Fatal("failed send/release/reconfigure changed expenditure", got)
	}
	before, _ := b.State(now)
	for i := 0; i < 100; i++ {
		_ = b.Accounting()
	}
	after, _ := b.State(now)
	if before != after {
		t.Fatal("diagnostic read modified ledger")
	}
}

func TestBudgetAccountingOverflowIsExplicit(t *testing.T) {
	a := BudgetAccounting{SpentHundredths: ^uint64(0) - 1}
	a.add(&a.SpentHundredths, 2)
	if !a.Overflow || a.SpentHundredths != ^uint64(0) || a.HoldingHundredths != 0 {
		t.Fatal(a)
	}
	a.add(&a.HoldingHundredths, 3)
	if !a.Overflow || a.HoldingHundredths != 3 {
		t.Fatal(a)
	}
}
