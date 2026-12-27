// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

// BudgetAccounting is diagnostic lifetime expenditure, not credit or on-wire delivery evidence.
type BudgetAccounting struct {
	SpentHundredths   uint64
	HoldingHundredths uint64
	Overflow          bool
	Faulted           bool
}

// BudgetObservation is one read-only ledger snapshot at its last accounting timestamp.
type BudgetObservation struct {
	HoldingAtAccountingTime     bool
	HoldingRemainingNanoseconds uint64
	State                       BudgetState
	Accounting                  BudgetAccounting
}

func (d *SendDomain) Observation() BudgetObservation {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	observation := BudgetObservation{State: BudgetState{CapacityBytesPerSecond: b.capacity,
		TokenHundredths: b.tokens, ReservedHundredths: b.reserved, Epoch: b.epoch}, Accounting: b.accounting}
	if b.hold != nil && b.hold.until.After(b.last) {
		observation.HoldingAtAccountingTime = true
		observation.HoldingRemainingNanoseconds = uint64(b.hold.until.Sub(b.last))
	}
	return observation
}

func (a *BudgetAccounting) add(counter *uint64, amount uint64) {
	if amount > ^uint64(0)-*counter {
		*counter = ^uint64(0)
		a.Overflow = true
		return
	}
	*counter += amount
}

// Accounting does not advance time, refill credit or change admission decisions.
func (b *Budget) Accounting() BudgetAccounting {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.accounting
}

func (d *SendDomain) Accounting() BudgetAccounting { return d.budget.Accounting() }

// ObserveAccounting fences a bounded capture boundary; it must not reenter the domain or perform network I/O.
func (d *SendDomain) ObserveAccounting(boundary func()) BudgetAccounting {
	d.mu.Lock()
	defer d.mu.Unlock()
	if boundary != nil {
		boundary()
	}
	return d.budget.Accounting()
}
