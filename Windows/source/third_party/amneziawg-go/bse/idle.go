// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"math/bits"
	"time"
)

// idleQuota is domain-owned, initially empty, with an absolute one-second burst cap.
type idleQuota struct {
	rate, tokens, reserved, remainder uint64
	last                              time.Time
}

type idleReservation struct {
	owner     *idleQuota
	remaining uint64
	closed    bool
}

type IdleQuotaState struct{ BytesPerSecond, TokenHundredths, ReservedHundredths uint64 }

// IdleRate reads configuration without advancing the quota clock.
func (d *SendDomain) IdleRate() uint64 {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.idle == nil {
		return 0
	}
	return d.idle.rate
}

func (q *idleQuota) advance(now time.Time) error {
	if now.Before(q.last) {
		return ErrBudgetTime
	}
	elapsed := now.Sub(q.last)
	q.last = now
	cap := q.rate * budgetScale
	if elapsed >= time.Second {
		q.tokens = cap
		q.remainder = 0
		return nil
	}
	hi, lo := bits.Mul64(uint64(elapsed), q.rate*budgetScale)
	var carry uint64
	lo, carry = bits.Add64(lo, q.remainder, 0)
	hi += carry
	add, remainder := bits.Div64(hi, lo, uint64(time.Second))
	if add >= cap-q.tokens {
		q.tokens = cap
		q.remainder = 0
	} else {
		q.tokens += add
		q.remainder = remainder
	}
	return nil
}

func (q *idleQuota) reserve(cost uint64, now time.Time) (*idleReservation, error) {
	if err := q.advance(now); err != nil {
		return nil, err
	}
	if cost > q.rate || cost*budgetScale > q.tokens-q.reserved {
		return nil, ErrBudget
	}
	r := &idleReservation{owner: q, remaining: cost * budgetScale}
	q.reserved += r.remaining
	return r, nil
}

func (q *idleQuota) spend(r *idleReservation, cost uint64, now time.Time) error {
	if r == nil || r.owner != q || r.closed || cost > q.rate || cost*budgetScale > r.remaining {
		return ErrReservation
	}
	if err := q.advance(now); err != nil {
		return err
	}
	charge := cost * budgetScale
	r.remaining -= charge
	q.reserved -= charge
	q.tokens -= charge
	return nil
}

func (q *idleQuota) release(r *idleReservation) {
	if r == nil || r.owner != q || r.closed {
		return
	}
	q.reserved -= r.remaining
	r.remaining = 0
	r.closed = true
}

// ConfigureIdle sets one shared absolute rate; changing it cancels idle grants without minting credit.
func (d *SendDomain) ConfigureIdle(rate uint64, now time.Time) error {
	if d == nil || rate > maxCapacity {
		return ErrBudget
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(func() time.Time { return now })
	if err != nil {
		return err
	}
	if now.Before(d.idleLast) {
		return ErrBudgetTime
	}
	var tokens uint64
	if d.idle != nil {
		if err := d.idle.advance(now); err != nil {
			return err
		}
		if d.idle.rate == rate {
			return nil
		}
		tokens = d.idle.tokens
	}
	for e := range d.episodes {
		if e.idleReservation != nil {
			if err := e.cancelLocked(); err != nil {
				return err
			}
		}
	}
	d.idleLast = now
	if rate == 0 {
		d.idle = nil
		return nil
	}
	d.idle = &idleQuota{rate: rate, tokens: min(tokens, rate*budgetScale), last: now}
	return nil
}

func (d *SendDomain) IdleState(now time.Time) (IdleQuotaState, error) {
	if d == nil {
		return IdleQuotaState{}, ErrBudget
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(func() time.Time { return now })
	if err != nil {
		return IdleQuotaState{}, err
	}
	if now.Before(d.idleLast) {
		return IdleQuotaState{}, ErrBudgetTime
	}
	if d.idle == nil {
		return IdleQuotaState{}, nil
	}
	if err := d.idle.advance(now); err != nil {
		return IdleQuotaState{}, err
	}
	return IdleQuotaState{d.idle.rate, d.idle.tokens, d.idle.reserved}, nil
}
