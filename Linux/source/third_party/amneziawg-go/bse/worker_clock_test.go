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

func TestWorkerUsesAdmissionClock(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := NewSendDomain(1000, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	plan := admissionEpisode()
	plan.slots = []Slot{{OuterBytes: 5}}
	e, err := d.admitEpisode(plan, 0, 0, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	err = e.Run(context.Background(), func(context.Context, Slot) (PreparedSlot, error) {
		return PreparedSlot{OuterBytes: 5, Send: func() error { sent++; return nil }}, nil
	})
	if err != nil || sent != 1 {
		t.Fatalf("sent=%d error=%v", sent, err)
	}
	state, err := d.State(now)
	if err != nil || state.ReservedHundredths != 0 {
		t.Fatal(state, err)
	}
}

func TestWorkerWaitUsesAdmissionEpoch(t *testing.T) {
	for _, held := range []bool{false, true} {
		now := time.Unix(100, 0)
		e := &ReservedEpisode{clock: func() time.Time { return now }}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		var err error
		if held {
			err = e.waitHeldSlot(ctx, nil, nil, now.Add(time.Hour))
		} else {
			err = e.waitSlot(ctx, nil, now.Add(time.Hour))
		}
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("held=%v: timer used wrong epoch: %v", held, err)
		}
	}
}

func TestWorkerClockWaitCancellation(t *testing.T) {
	now := time.Unix(100, 0)
	e := &ReservedEpisode{clock: func() time.Time { return now }}
	closed := make(chan struct{})
	close(closed)
	if err := e.waitHeldSlot(context.Background(), closed, nil, now.Add(time.Hour)); err != ErrReservation {
		t.Fatal(err)
	}
	if err := e.waitHeldSlot(context.Background(), nil, closed, now.Add(time.Hour)); err != ErrHoldDeadline {
		t.Fatal(err)
	}
	var absent *ReservedEpisode
	if err := absent.waitSlot(context.Background(), nil, now); err != ErrSchedule {
		t.Fatal(err)
	}
}
