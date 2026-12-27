// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"math/bits"
	"time"
)

var ErrHoldDeadline = errors.New("BSE holding deadline reached; resolve ready data")

type holding struct {
	reservation  *Reservation
	start, until time.Time
	charged      uint64
}

// holdingUnits rounds cumulative Q up, preventing per-event rounding drift.
func holdingUnits(capacity uint64, duration time.Duration) uint64 {
	hi, lo := bits.Mul64(uint64(duration), budgetScale*capacity)
	q, r := bits.Div64(hi, lo, uint64(time.Second))
	if r != 0 {
		q++
	}
	return q
}

// BeginHolding covers one domain's union of intentional idle, not each peer.
func (b *Budget) BeginHolding(r *Reservation, until, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.valid(r) || b.hold != nil || !until.After(now) {
		return ErrReservation
	}
	if err := b.advance(now); err != nil {
		return err
	}
	duration := until.Sub(now)
	// A fully reserved interval cannot exceed Bmax/C_ref = 30 milliseconds.
	if duration > 30*time.Millisecond || holdingUnits(b.capacity, duration) > r.remaining {
		return ErrBudget
	}
	b.hold = &holding{reservation: r, start: now, until: until}
	return nil
}

// advanceHolding integrates refill and Q together without a false refill-first cap.
func (b *Budget) advanceHolding(now time.Time) error {
	h := b.hold
	deadline := !now.Before(h.until)
	end := now
	if deadline {
		end = h.until
	}
	elapsed := end.Sub(b.last)
	hi, lo := bits.Mul64(uint64(elapsed), 10*b.capacity)
	var carry uint64
	lo, carry = bits.Add64(lo, b.remainder, 0)
	hi += carry
	refill, remainder := bits.Div64(hi, lo, uint64(time.Second))
	cumulative := holdingUnits(b.capacity, end.Sub(h.start))
	charge := cumulative - h.charged
	b.tokens += refill
	b.tokens -= charge
	b.reserved -= charge
	h.reservation.remaining -= charge
	h.charged = cumulative
	b.accounting.add(&b.accounting.HoldingHundredths, charge)
	b.remainder = remainder
	b.last = end
	if maximum := 3 * b.capacity; b.tokens >= maximum {
		b.tokens = maximum
		b.remainder = 0
	}
	if deadline {
		b.hold = nil
		return ErrHoldDeadline
	}
	return nil
}

// EndHolding accounts elapsed idle before h(t) changes to occupied or unavailable.
func (b *Budget) EndHolding(now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := b.advance(now)
	if err != nil && err != ErrHoldDeadline {
		return err
	}
	b.hold = nil
	return err
}

// HoldingDeadline supplies the adapter's mandatory independent timer event.
func (b *Budget) HoldingDeadline() (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hold == nil {
		return time.Time{}, false
	}
	return b.hold.until, true
}
