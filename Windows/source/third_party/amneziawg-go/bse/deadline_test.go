// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"testing"
	"time"
)

func TestRetryDelaySamplesClockUnderDomainLock(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(100000, now)
	called := false
	_, err := d.retryDelay(1, func() time.Time {
		called = true
		if d.mu.TryLock() {
			d.mu.Unlock()
			t.Fatal("clock sampled before domain lock")
		}
		return now.Add(time.Second)
	})
	if err != nil || !called {
		t.Fatal(called, err)
	}
	if _, err := d.RetryDelay(1, now); err != ErrBudgetTime {
		t.Fatal("explicit backwards clock accepted", err)
	}
}

func TestEpisodeAbsoluteDeadline(t *testing.T) {
	for _, mode := range []string{"allowed", "expired", "callback delay", "admission late"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(100000, now.Add(-time.Second))
			e := idleEpisode(0)
			e.mode = Active
			deadline := now.Add(1500 * time.Microsecond)
			e, err := e.WithDeadline(deadline)
			if err != nil {
				t.Fatal(err)
			}
			e, _ = e.WithDeadline(deadline.Add(time.Second))
			if !e.deadline.Equal(deadline) {
				t.Fatal("deadline extended")
			}
			if mode == "admission late" {
				now = now.Add(time.Millisecond)
			}
			var timerDelay time.Duration
			grant, err := d.admitEpisode(e, 0, 0, func() time.Time { return now }, func(delay time.Duration, f func()) *time.Timer { timerDelay = delay; return nil })
			if mode == "admission late" {
				if err != ErrSchedule {
					t.Fatal(err)
				}
				state, _ := d.State(now)
				if state.ReservedHundredths != 0 {
					t.Fatal(state)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer grant.Cancel()
			if timerDelay != 1500*time.Microsecond {
				t.Fatal(timerDelay)
			}
			now = now.Add(time.Millisecond)
			if mode == "expired" {
				now = deadline
			}
			admit := func() error {
				if mode == "callback delay" {
					now = deadline
				}
				return nil
			}
			calls := 0
			err = grant.submit(0, 100, func() time.Time { return now }, admit, func() error { calls++; return nil })
			if mode == "allowed" {
				if err != nil || calls != 1 {
					t.Fatal(calls, err)
				}
			} else if err != ErrSchedule || calls != 0 {
				t.Fatal(calls, err)
			}
			state, _ := d.State(now)
			if state.ReservedHundredths != 0 {
				t.Fatal(state)
			}
		})
	}
}

func TestCoverHintAdmissionIdentity(t *testing.T) {
	k, now := coverFixture(t)
	if !k.AcceptHint(hintBody(0, 500), 1, now) {
		t.Fatal("fixture")
	}
	first, ok := k.PeekHint(now)
	if !ok {
		t.Fatal("peek")
	}
	again, ok := k.PeekHint(now)
	if !ok || first != again {
		t.Fatal("peek consumed")
	}
	if !k.AcceptHint(hintBody(0, 400), 2, now.Add(100*time.Millisecond)) {
		t.Fatal("replacement")
	}
	second, ok := k.PeekHint(now.Add(100 * time.Millisecond))
	if !ok || !first.ExpiresAt.Equal(second.ExpiresAt) {
		t.Fatal("collision fixture")
	}
	if k.ConsumeHint(first) {
		t.Fatal("old admission consumed replacement")
	}
	if !k.ConsumeHint(second) || k.ConsumeHint(second) {
		t.Fatal("once-only consumption")
	}
}
