// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"math/bits"
	"sync"
	"time"
)

var (
	ErrBudget      = errors.New("BSE budget unavailable")
	ErrBudgetTime  = errors.New("BSE budget clock moved backwards")
	ErrReservation = errors.New("invalid BSE budget reservation")
)

const budgetScale uint64 = 100
const maxCapacity uint64 = 1_000_000_000_000

// Budget is shared by every peer and Device belonging to one egress domain.
type Budget struct {
	mu         sync.Mutex
	capacity   uint64
	tokens     uint64
	reserved   uint64
	remainder  uint64
	last       time.Time
	epoch      uint64
	hold       *holding
	accounting BudgetAccounting
	failure    error
}

// Reservation is an opaque, single-domain permission with no independent credit.
type Reservation struct {
	self      *Reservation
	owner     *Budget
	epoch     uint64
	remaining uint64
	closed    bool
}

type BudgetState struct {
	CapacityBytesPerSecond uint64
	TokenHundredths        uint64
	ReservedHundredths     uint64
	Epoch                  uint64
}

func NewBudget(capacityBytesPerSecond uint64, now time.Time) (*Budget, error) {
	if capacityBytesPerSecond == 0 || capacityBytesPerSecond > maxCapacity {
		return nil, ErrBudget
	}
	return &Budget{capacity: capacityBytesPerSecond, last: now, epoch: 1}, nil
}

// advance retains fractional refill and includes reserved credit in the bucket cap.
func (b *Budget) advance(now time.Time) error {
	if b.failure != nil {
		return b.failure
	}
	if now.Before(b.last) {
		return ErrBudgetTime
	}
	if b.hold != nil {
		return b.advanceHolding(now)
	}
	elapsed := now.Sub(b.last)
	b.last = now
	maximum := 3 * b.capacity
	if elapsed >= 300*time.Millisecond {
		b.tokens = maximum
		b.remainder = 0
		return nil
	}
	hi, lo := bits.Mul64(uint64(elapsed), 10*b.capacity)
	var carry uint64
	lo, carry = bits.Add64(lo, b.remainder, 0)
	hi += carry
	add, remainder := bits.Div64(hi, lo, uint64(time.Second))
	if add >= maximum-b.tokens {
		b.tokens = maximum
		b.remainder = 0
	} else {
		b.tokens += add
		b.remainder = remainder
	}
	return nil
}

// Reserve never spends tokens and cannot create room for additional refill.
func (b *Budget) Reserve(bytes uint64, now time.Time) (*Reservation, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.advance(now); err != nil {
		return nil, err
	}
	if bytes > 3*b.capacity/budgetScale || bytes*budgetScale > b.tokens-b.reserved {
		return nil, ErrBudget
	}
	n := bytes * budgetScale
	b.reserved += n
	r := &Reservation{owner: b, epoch: b.epoch, remaining: n}
	r.self = r
	return r, nil
}

func (b *Budget) valid(r *Reservation) bool {
	return b.failure == nil && r != nil && r.self == r && r.owner == b && !r.closed && r.epoch == b.epoch
}

// Spend consumes actual accounted bytes from a reservation without refilling it.
func (b *Budget) Spend(r *Reservation, bytes uint64, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.valid(r) || (b.hold != nil && b.hold.reservation == r) || bytes > r.remaining/budgetScale {
		return ErrReservation
	}
	if err := b.advance(now); err != nil {
		return err
	}
	n := bytes * budgetScale
	r.remaining -= n
	b.reserved -= n
	b.tokens -= n
	b.accounting.add(&b.accounting.SpentHundredths, n)
	return nil
}

// Release returns only unused permission; spent tokens are never restored.
func (b *Budget) Release(r *Reservation) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.valid(r) || (b.hold != nil && b.hold.reservation == r) {
		return ErrReservation
	}
	b.reserved -= r.remaining
	r.remaining = 0
	r.closed = true
	return nil
}

// Reconfigure cancels old reservations and cannot mint tokens on a capacity increase.
func (b *Budget) Reconfigure(capacityBytesPerSecond uint64, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if capacityBytesPerSecond == 0 || capacityBytesPerSecond > maxCapacity {
		return ErrBudget
	}
	if err := b.advance(now); err != nil {
		return err
	}
	if capacityBytesPerSecond == b.capacity {
		return nil
	}
	if b.epoch == ^uint64(0) {
		return ErrBudget
	}
	b.capacity = capacityBytesPerSecond
	b.epoch++
	b.reserved = 0
	b.remainder = 0
	b.hold = nil
	if maximum := 3 * b.capacity; b.tokens > maximum {
		b.tokens = maximum
	}
	return nil
}

func (b *Budget) State(now time.Time) (BudgetState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.advance(now); err != nil {
		return BudgetState{}, err
	}
	return BudgetState{b.capacity, b.tokens, b.reserved, b.epoch}, nil
}

// RetryDelay estimates refill only; callers must re-admit and account any holding separately.
func (b *Budget) RetryDelay(bytes uint64, now time.Time) (time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.advance(now); err != nil {
		return 0, err
	}
	maximum := 3 * b.capacity
	if bytes > maximum/budgetScale {
		return 0, ErrBudget
	}
	need := bytes * budgetScale
	if need <= b.tokens-b.reserved {
		return 0, nil
	}
	if b.hold != nil || need > maximum-b.reserved {
		return 0, ErrBudget
	}
	deficit := need - (b.tokens - b.reserved)
	hi, lo := bits.Mul64(deficit, uint64(time.Second))
	var borrow uint64
	lo, borrow = bits.Sub64(lo, b.remainder, 0)
	hi -= borrow
	ns, rest := bits.Div64(hi, lo, 10*b.capacity)
	if rest != 0 {
		ns++
	}
	return time.Duration(ns), nil
}

// DefenseCost never turns aggregation savings into credit for later datagrams.
func DefenseCost(outerBytes, uniqueCoreCredit uint64) uint64 {
	if outerBytes <= uniqueCoreCredit {
		return 0
	}
	return outerBytes - uniqueCoreCredit
}
