// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCheckedClockPublicEpisode(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := newSendDomainClock(1_000_000, func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	plan := admissionEpisode()
	plan.slots = []Slot{{OuterBytes: 5}}
	// Fixed clock tests disable the independent real-time watchdog.
	e, err := d.admitEpisode(plan, 0, 0, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !e.start.Equal(now) {
		t.Fatal("wall epoch used for admission", e.start)
	}
	sent := 0
	err = e.Run(context.Background(), func(context.Context, Slot) (PreparedSlot, error) {
		return PreparedSlot{OuterBytes: 5, Send: func() error { sent++; return nil }}, nil
	})
	if err != nil || sent != 1 {
		t.Fatal(sent, err)
	}
}

func TestCheckedClockHeldFailureCleanup(t *testing.T) {
	for _, action := range []string{"take", "cancel", "expire", "timer", "wait", "append-window"} {
		t.Run(action, func(t *testing.T) {
			now := time.Unix(100, 0)
			fail := false
			cause := errors.New("clock fault")
			d, err := newSendDomainClock(1_000_000, func() (time.Time, error) {
				if fail {
					return time.Time{}, cause
				}
				return now, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Second)
			e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 100, time.Now, nil)
			if err != nil {
				t.Fatal(err)
			}
			var timer func()
			h, err := e.holdPacketsMode([][]byte{{1, 2, 3}}, time.Millisecond, func(_ time.Duration, f func()) *time.Timer { timer = f; return nil }, true)
			if err != nil {
				t.Fatal(err)
			}
			owned := h.packets[0]
			fail = true
			switch action {
			case "take":
				_, err = h.Take()
			case "cancel":
				err = e.Cancel()
			case "expire":
				e.expire()
			case "timer":
				timer()
			case "wait":
				err = e.waitHeldSlot(context.Background(), e.done, h.done, now.Add(time.Second))
			case "append-window":
				if _, ok := h.ProgressiveAppendWindow(); ok {
					t.Fatal("faulted append window")
				}
			}
			if err != nil && !errors.Is(err, cause) {
				t.Fatal(err)
			}
			if !e.closed || !h.closed || len(d.episodes) != 0 || d.held != nil || d.exitHeld != nil {
				t.Fatal("retained owner")
			}
			for _, b := range owned {
				if b != 0 {
					t.Fatal("uncleared packet")
				}
			}
			if !d.Accounting().Faulted {
				t.Fatal("missing clock fault")
			}
		})
	}
}

func TestCheckedClockSlotFailureAfterAdmission(t *testing.T) {
	for _, exit := range []bool{false, true} {
		now := time.Unix(100, 0)
		cause := errors.New("clock failure after slot admission")
		fail := false
		d, err := newSendDomainClock(1_000_000, func() (time.Time, error) {
			if fail {
				return time.Time{}, cause
			}
			return now, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
		e, err := d.admitEpisode(admissionEpisode(), 0, 100, time.Now, nil)
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Millisecond)
		admit := func() error { fail = true; return nil }
		send := func() error { t.Fatal("send crossed failed clock boundary"); return nil }
		if exit {
			err = e.SubmitExit(5, admit, send)
		} else {
			err = e.Submit(0, 5, admit, send)
		}
		if !errors.Is(err, cause) || !e.closed || d.budget.reserved != 0 {
			t.Fatal(err)
		}
	}
}
