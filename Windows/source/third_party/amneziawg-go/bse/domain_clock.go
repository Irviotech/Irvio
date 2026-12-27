// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/bseclock"
	"time"
)

// NewHighResolutionSendDomain owns the platform clock for one BSE egress budget.
func NewHighResolutionSendDomain(capacity uint64) (*SendDomain, error) {
	return newSendDomainClock(capacity, bseclock.Now)
}

// NewModeController inherits the domain's clock without acquiring its submit mutex.
func (d *SendDomain) NewModeController(policy ModePolicy) (*ModeController, error) {
	if d == nil {
		return nil, ErrBudget
	}
	if d.clock == nil {
		return NewModeController(policy)
	}
	return newModeControllerClock(policy, d.clock)
}

// NewKeyCapabilities binds hint deadlines to the same epoch as admission.
func (d *SendDomain) NewKeyCapabilities(local, required Capabilities, policy CoverPolicy) (*KeyCapabilities, error) {
	if d == nil || d.clock == nil {
		return NewKeyCapabilitiesWithCover(local, required, policy)
	}
	return newKeyCapabilitiesClock(local, required, policy, d.clock)
}

// newSendDomainClock keeps injected sources internal to clock-coherence tests.
func newSendDomainClock(capacity uint64, clock func() (time.Time, error)) (*SendDomain, error) {
	if clock == nil {
		return nil, ErrBudgetTime
	}
	now, err := clock()
	if err != nil {
		return nil, err
	}
	d, err := NewSendDomain(capacity, now)
	if err != nil {
		return nil, err
	}
	d.clock, d.clockLast = clock, now
	return d, nil
}

// sampleClockLocked latches errors before any permission can cross the submit boundary.
func (d *SendDomain) sampleClockLocked(fallback func() time.Time) (time.Time, error) {
	if d.failure != nil {
		return time.Time{}, d.failure
	}
	if d.clock == nil {
		if fallback == nil {
			return time.Time{}, ErrBudgetTime
		}
		return fallback(), nil
	}
	now, err := d.clock()
	if err == nil && now.Before(d.clockLast) {
		err = ErrBudgetTime
	}
	if err != nil {
		d.failClosedLocked(err)
		return time.Time{}, d.failure
	}
	d.clockLast = now
	return now, nil
}
