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

func TestCheckedDomainClockAdmissionBoundary(t *testing.T) {
	for _, backwards := range []bool{false, true} {
		now := time.Unix(100, 0)
		cause := errors.New("QPC unavailable")
		fail := false
		reads := 0
		d, err := newSendDomainClock(1000, func() (time.Time, error) {
			reads++
			if fail && !backwards {
				return time.Time{}, cause
			}
			return now, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.RetryDelayNow(1); err != nil {
			t.Fatal(err)
		}
		if err := d.Transmit(1, func() error { t.Fatal("initial free credit"); return nil }); !errors.Is(err, ErrBudget) {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
		sent := false
		err = d.TransmitAdmitted(5, func() error {
			fail = true
			if backwards {
				now = now.Add(-time.Nanosecond)
			}
			return nil
		}, func() error { sent = true; return nil })
		want := cause
		if backwards {
			want = ErrBudgetTime
		}
		if sent || !errors.Is(err, want) || !errors.Is(err, ErrDomainClosed) {
			t.Fatal(sent, err)
		}
		readCount := reads
		fail = false
		now = now.Add(time.Hour)
		if err := d.Transmit(0, func() error { t.Fatal("revived send"); return nil }); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if _, err := d.StateNow(); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if _, err := d.RetryDelayNow(0); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if err := d.ReconfigureNow(2000); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if reads != readCount || d.budget.reserved != 0 || d.budget.tokens != 0 {
			t.Fatal("faulted clock reused or credit retained")
		}
	}
}

func TestCheckedDomainClockInitialization(t *testing.T) {
	if _, err := newSendDomainClock(1000, nil); err == nil {
		t.Fatal("nil clock accepted")
	}
	cause := errors.New("clock init failure")
	if _, err := newSendDomainClock(1000, func() (time.Time, error) { return time.Time{}, cause }); !errors.Is(err, cause) {
		t.Fatal(err)
	}
}

func TestCheckedDomainClockOverridesWallEpoch(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := newSendDomainClock(1000, func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := d.Transmit(10, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	state, err := d.StateNow()
	if err != nil || state.TokenHundredths != 2000 {
		t.Fatal(state, err)
	}
	if err := d.ReconfigureNow(2000); err != nil {
		t.Fatal(err)
	}
	state, err = d.StateNow()
	if err != nil || state.TokenHundredths != 2000 {
		t.Fatal("capacity change minted credit", state, err)
	}
}
