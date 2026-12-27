// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

// GrowReservation funds additional exit cost without minting credit or changing holding deadlines.
func (b *Budget) GrowReservation(r *Reservation, bytes uint64, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.valid(r) {
		return ErrReservation
	}
	if err := b.advance(now); err != nil {
		return err
	}
	if bytes > 3*b.capacity/budgetScale || bytes*budgetScale > b.tokens-b.reserved {
		return ErrBudget
	}
	n := bytes * budgetScale
	r.remaining += n
	b.reserved += n
	return nil
}

// growAndBeginHolding atomically funds a new Q interval and exit without changing existing permission on failure.
func (b *Budget) growAndBeginHolding(r *Reservation, exitBytes uint64, until, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.valid(r) || b.hold != nil || !until.After(now) {
		return ErrReservation
	}
	if until.Sub(now) > 8*time.Millisecond || exitBytes > 3*b.capacity/budgetScale {
		return ErrBudget
	}
	if err := b.advance(now); err != nil {
		return err
	}
	n := exitBytes*budgetScale + holdingUnits(b.capacity, until.Sub(now))
	if n > b.tokens-b.reserved {
		return ErrBudget
	}
	r.remaining += n
	b.reserved += n
	b.hold = &holding{reservation: r, start: now, until: until}
	return nil
}
