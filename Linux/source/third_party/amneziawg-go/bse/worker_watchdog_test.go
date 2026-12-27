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

func TestWorkerWatchdogBetweenPrepareAndSubmit(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := NewSendDomain(1000, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	e, err := d.admitEpisode(admissionEpisode(), 0, 0, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	prepared, released, sent := 0, 0, 0
	err = e.run(context.Background(), func(_ context.Context, slot Slot) (PreparedSlot, error) {
		prepared++
		now = e.start.Add(4 * time.Millisecond)
		e.expire()
		return PreparedSlot{OuterBytes: slot.OuterBytes,
			Send:    func() error { sent++; return nil },
			Release: func() { released++ }}, nil
	}, clock, func(_ context.Context, _ <-chan struct{}, due time.Time) error { now = due; return nil })
	if !errors.Is(err, ErrReservation) {
		t.Fatalf("expired grant: %v", err)
	}
	if prepared != 1 || released != 1 || sent != 0 {
		t.Fatalf("prepared=%d released=%d sent=%d", prepared, released, sent)
	}
	state, err := d.State(now)
	if err != nil || state.ReservedHundredths != 0 || state.TokenHundredths != 3000 {
		t.Fatalf("expiry leaked reservation or spent credit: %+v, %v", state, err)
	}
}
