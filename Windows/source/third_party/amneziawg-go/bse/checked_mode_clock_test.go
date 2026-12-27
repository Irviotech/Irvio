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

func TestCheckedModeClockEpochAndFailure(t *testing.T) {
	for _, backward := range []bool{false, true} {
		now := time.Unix(100, 0)
		fail := false
		cause := errors.New("mode clock unavailable")
		reads := 0
		c, err := newModeControllerClock(ModePolicy{ActivityWindow: 10 * time.Millisecond, BulkQueueBytes: 1024}, func() (time.Time, error) {
			reads++
			if fail && !backward {
				return time.Time{}, cause
			}
			return now, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.ReconcileReadiness(true, true); err != nil {
			t.Fatal(err)
		}
		if err := c.ObserveNow(UsefulRx); err != nil {
			t.Fatal(err)
		}
		s, err := c.StateNow()
		if err != nil || !s.CanStart || s.Mode != Active {
			t.Fatal(s, err)
		}
		now = now.Add(10 * time.Millisecond)
		if err := c.ObserveNow(DummyRx); err != nil {
			t.Fatal(err)
		}
		s, err = c.StateNow()
		if err != nil || s.Mode != Idle || s.CanStart {
			t.Fatal("dummy extended activity", s, err)
		}
		fail = true
		want := cause
		if backward {
			now = now.Add(-time.Nanosecond)
			want = ErrBudgetTime
		}
		if err := c.SetQueueNow(2048); !errors.Is(err, want) {
			t.Fatal(err)
		}
		count := reads
		fail = false
		now = now.Add(time.Hour)
		if _, err := c.StateNow(); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if err := c.ReconcileReadiness(true, true); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if err := c.ObserveNow(UsefulTx); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if reads != count || c.pathReady || c.keyReady {
			t.Fatal("faulted controller revived")
		}
	}
}

func TestCheckedModeClockAttachment(t *testing.T) {
	now := time.Unix(100, 0)
	fail := false
	cause := errors.New("shared clock failure")
	clock := func() (time.Time, error) {
		if fail {
			return time.Time{}, cause
		}
		return now, nil
	}
	d, _ := newSendDomainClock(1000, clock)
	c, _ := newModeControllerClock(ModePolicy{ActivityWindow: time.Millisecond, BulkQueueBytes: 1024}, clock)
	now = now.Add(time.Second)
	if err := c.ReconcileReadiness(true, true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetQueueNow(100); err != nil {
		t.Fatal(err)
	}
	state, err := c.StateNow()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := d.admitEpisode(admissionEpisode(), 0, 0, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AttachNow(grant, state.Revision); err != nil {
		t.Fatal(err)
	}
	fail = true
	if _, err := c.StateNow(); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	if _, err := d.StateNow(); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	if !grant.closed || d.budget.reserved != 0 {
		t.Fatal("shared fault retained grant")
	}
}
