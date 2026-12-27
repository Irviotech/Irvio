// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// RetryError reports refill-only admission failure, never an error returned by Bind.
type RetryError struct{ Delay time.Duration }

func (e *RetryError) Error() string { return ErrBudget.Error() }
func (e *RetryError) Unwrap() error { return ErrBudget }

// SendDomain serializes final submit and capacity changes across attached Devices.
type SendDomain struct {
	traffic      *trafficBudget
	diagnosticID uint64
	mu           sync.Mutex
	budget       *Budget
	episodes     map[*ReservedEpisode]struct{}
	held         *PacketHold
	exitHeld     *PacketHold
	idle         *idleQuota
	idleLast     time.Time
	holdStats    PacketHoldStats
	slotTiming   SlotAdmissionTiming
	clock        func() (time.Time, error)
	clockLast    time.Time
	failure      error
}

var sendDomainDiagnosticSequence atomic.Uint64

// DiagnosticID is process-local, stable across epochs and unrelated to peer/key identity.
func (d *SendDomain) DiagnosticID() uint64 {
	if d == nil {
		return 0
	}
	return d.diagnosticID
}

func NewSendDomain(capacity uint64, now time.Time) (*SendDomain, error) {
	b, err := NewBudget(capacity, now)
	if err != nil {
		return nil, err
	}
	return &SendDomain{diagnosticID: sendDomainDiagnosticSequence.Add(1), budget: b, idleLast: now}, nil
}

// Transmit accounts the whole attempted batch conservatively, including Bind errors.
func (d *SendDomain) Transmit(cost uint64, send func() error) error {
	return d.transmit(cost, time.Now, send)
}

func (d *SendDomain) transmit(cost uint64, clock func() time.Time, send func() error) error {
	return d.transmitAdmitted(cost, clock, nil, send)
}

func (d *SendDomain) TransmitAdmitted(cost uint64, admit, send func() error) error {
	return d.transmitAdmitted(cost, time.Now, admit, send)
}

func (d *SendDomain) transmitAdmitted(cost uint64, clock func() time.Time, admit, send func() error) error {
	if d == nil || send == nil {
		return ErrBudget
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(clock)
	if err != nil {
		return err
	}
	if d.held != nil && !now.Before(d.held.until) {
		if err := d.held.yieldLocked(now); err != nil {
			return err
		}
	}
	r, err := d.budget.Reserve(cost, now)
	if err != nil {
		if errors.Is(err, ErrBudget) {
			if delay, retryErr := d.budget.RetryDelay(cost, now); retryErr == nil && delay > 0 {
				return &RetryError{Delay: delay}
			}
		}
		return err
	}
	defer d.budget.Release(r)
	if admit != nil {
		if err := admit(); err != nil {
			return err
		}
	}
	now, err = d.sampleClockLocked(clock)
	if err != nil {
		return err
	}
	if d.held != nil && !now.Before(d.held.until) {
		if err := d.held.yieldLocked(now); err != nil {
			return err
		}
	}
	if err := d.budget.Spend(r, cost, now); err != nil {
		return err
	}
	if d.held != nil {
		if err := d.held.yieldLocked(now); err != nil {
			return err
		}
	}
	return send()
}

func (d *SendDomain) Reconfigure(capacity uint64, now time.Time) error {
	return d.reconfigure(capacity, func() time.Time { return now })
}

// ReconfigureNow samples the capacity epoch time under the shared submit lock.
func (d *SendDomain) ReconfigureNow(capacity uint64) error {
	return d.reconfigure(capacity, time.Now)
}

func (d *SendDomain) reconfigure(capacity uint64, clock func() time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(clock)
	if err != nil {
		return err
	}
	if capacity == 0 || capacity > maxCapacity {
		return ErrBudget
	}
	if d.held != nil && !now.Before(d.held.until) {
		if err := d.held.yieldLocked(now); err != nil {
			return err
		}
	}
	before, err := d.budget.State(now)
	if err != nil {
		return err
	}
	if d.held != nil && before.CapacityBytesPerSecond != capacity {
		if err := d.held.finishLocked(now, false); err != nil {
			return err
		}
	}
	if err := d.budget.Reconfigure(capacity, now); err != nil {
		return err
	}
	if before.CapacityBytesPerSecond != capacity {
		if d.exitHeld != nil {
			d.exitHeld.discardExitLocked()
		}
		for e := range d.episodes {
			if e.idleReservation != nil {
				e.idleReservation.owner.release(e.idleReservation)
			}
			e.closed = true
			close(e.done)
			if e.timer != nil {
				e.timer.Stop()
			}
			delete(d.episodes, e)
		}
	}
	return nil
}

func (d *SendDomain) State(now time.Time) (BudgetState, error) {
	return d.state(func() time.Time { return now })
}

// StateNow observes the ledger after acquiring the same lock as concurrent sends.
func (d *SendDomain) StateNow() (BudgetState, error) {
	return d.state(time.Now)
}

func (d *SendDomain) state(clock func() time.Time) (BudgetState, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(clock)
	if err != nil {
		return BudgetState{}, err
	}
	if d.held != nil && !now.Before(d.held.until) {
		if err := d.held.yieldLocked(now); err != nil {
			return BudgetState{}, err
		}
	}
	return d.budget.State(now)
}

// RetryDelay is advisory and neither reserves tokens nor authorizes delayed sends.
func (d *SendDomain) RetryDelay(cost uint64, now time.Time) (time.Duration, error) {
	return d.retryDelay(cost, func() time.Time { return now })
}

// RetryDelayNow samples time after locking, so concurrent sends cannot overtake the observation.
func (d *SendDomain) RetryDelayNow(cost uint64) (time.Duration, error) {
	return d.retryDelay(cost, time.Now)
}

func (d *SendDomain) retryDelay(cost uint64, clock func() time.Time) (time.Duration, error) {
	if d == nil {
		return 0, ErrBudget
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(clock)
	if err != nil {
		return 0, err
	}
	if d.held != nil && !now.Before(d.held.until) {
		if err := d.held.yieldLocked(now); err != nil {
			return 0, err
		}
	}
	return d.budget.RetryDelay(cost, now)
}
