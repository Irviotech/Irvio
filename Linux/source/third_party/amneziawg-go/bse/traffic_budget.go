// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"crypto/rand"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bseclock"
)

const (
	TrafficPercent            uint64 = 5
	TrafficBurstBytes         uint64 = 4096
	TrafficRateBytesPerSecond uint64 = 16384
	TrafficIdleExpiry                = time.Second
	TrafficFailurePause              = time.Second
)

// TrafficBudgetState contains byte counters only, never application or peer identifiers.
type TrafficBudgetState struct {
	UsefulBytes, OptionalAttemptedBytes, MandatoryOverheadBytes uint64
	CreditHundredths                                            uint64
	ObservedUsefulBytesPerSecond, OptionalLimitBytesPerSecond   uint64
	Profile, CalibrationSeconds                                 uint8
	Calibrated                                                  bool
}

type trafficBudget struct {
	state                       TrafficBudgetState
	rate                        uint64
	last, usefulAt, pausedUntil time.Time
	adaptive                    adaptiveTraffic
}

// NewTrafficFundedSendDomain has no capacity estimate and no time-funded cover credit.
func NewTrafficFundedSendDomain() (*SendDomain, error) {
	return newTrafficFundedDomain(bseclock.Now)
}

func newTrafficFundedDomain(clock func() (time.Time, error)) (*SendDomain, error) {
	var seed [2]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return newAdaptiveTrafficDomain(clock, seed)
}

func newAdaptiveTrafficDomain(clock func() (time.Time, error), seed [2]byte) (*SendDomain, error) {
	d, err := newSendDomainClock(1, clock)
	if err != nil {
		return nil, err
	}
	d.traffic = &trafficBudget{last: d.clockLast}
	d.traffic.initAdaptive(seed)
	return d, nil
}

func (d *SendDomain) TrafficFunded() bool { return d != nil && d.traffic != nil }

func (d *SendDomain) TrafficState() TrafficBudgetState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.traffic == nil {
		return TrafficBudgetState{}
	}
	return d.traffic.state
}

// TransmitTraffic never retries optional sends and never funds them from failed submits.
func (d *SendDomain) TransmitTraffic(useful, outer uint64, optional bool, admit, send func() error) error {
	if !d.TrafficFunded() || send == nil || optional && useful != 0 {
		return ErrBudget
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(time.Now)
	if err != nil {
		return err
	}
	t := d.traffic
	elapsed := now.Sub(t.last)
	t.last = now
	if elapsed > time.Second {
		elapsed = time.Second
	}
	refill := uint64(elapsed) * t.state.OptionalLimitBytesPerSecond / uint64(time.Second)
	t.rate = min(TrafficBurstBytes, t.rate+refill)
	t.advanceAdaptive(now)
	if t.usefulAt.IsZero() || now.Sub(t.usefulAt) >= TrafficIdleExpiry {
		t.state.CreditHundredths = 0
	}
	if optional && (now.Before(t.pausedUntil) || outer > TrafficBurstBytes || outer > t.rate || outer > t.state.CreditHundredths/100) {
		return ErrBudget
	}
	if admit != nil {
		if err := admit(); err != nil {
			return err
		}
	}
	now, err = d.sampleClockLocked(time.Now)
	if err != nil {
		return err
	}
	if optional && (t.usefulAt.IsZero() || now.Sub(t.usefulAt) >= TrafficIdleExpiry) {
		t.state.CreditHundredths = 0
		return ErrBudget
	}
	if optional {
		t.state.CreditHundredths -= outer * 100
		t.rate -= outer
		saturatingTrafficAdd(&t.state.OptionalAttemptedBytes, outer)
	}
	if err := send(); err != nil {
		t.state.CreditHundredths = 0
		t.rate = 0
		t.state.OptionalLimitBytesPerSecond = min(t.state.OptionalLimitBytesPerSecond, 256)
		t.pausedUntil = now.Add(TrafficFailurePause)
		return err
	}
	if !optional {
		saturatingTrafficAdd(&t.state.MandatoryOverheadBytes, DefenseCost(outer, useful))
		if useful != 0 {
			t.observeUseful(now, useful)
			saturatingTrafficAdd(&t.state.UsefulBytes, useful)
			room := TrafficBurstBytes*100 - t.state.CreditHundredths
			if useful >= (room+TrafficPercent-1)/TrafficPercent {
				t.state.CreditHundredths += room
			} else {
				t.state.CreditHundredths += useful * TrafficPercent
			}
			t.usefulAt = now
		}
	}
	return nil
}

func saturatingTrafficAdd(dst *uint64, n uint64) {
	if n > ^uint64(0)-*dst {
		*dst = ^uint64(0)
	} else {
		*dst += n
	}
}
