// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"testing"
	"time"
)

// This characterization records the current overtaking defect, not a FIFO acceptance gate.
func TestProgressiveDisplacementOvertakingCharacterization(t *testing.T) {
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	d, err := NewSendDomain(1000, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	plan := admissionEpisode()
	plan.slots = []Slot{{250 * time.Microsecond, 5}, {2 * time.Millisecond, 5}}
	e, err := d.admitEpisode(plan, time.Millisecond, 3, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Cancel()
	h, err := e.holdPacketsMode([][]byte{{1}}, time.Millisecond, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var order []byte
	var run func()
	err = e.startProgressiveHeld(context.Background(), h, []int{1, 0},
		func(context.Context, Slot, [][]byte) (PreparedSlot, error) {
			t.Fatal("displaced packet unexpectedly reached scheduled preparation")
			return PreparedSlot{}, ErrSchedule
		},
		func(_ context.Context, packets [][]byte) error {
			return e.SubmitExit(1, nil, func() error {
				for _, p := range packets {
					order = append(order, p[0])
				}
				return nil
			})
		},
		func(err error) {
			if err != nil {
				t.Fatal(err)
			}
		}, clock,
		func(context.Context, <-chan struct{}, <-chan struct{}, time.Time) error { return ErrHoldDeadline },
		func(f func()) { run = f })
	if err != nil {
		t.Fatal(err)
	}
	if err := d.transmit(1, clock, func() error {
		if d.exitHeld != h {
			t.Fatal("old packet was not transferred to funded exit")
		}
		order = append(order, 2)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	run()
	if string(order) != string([]byte{2, 1}) {
		t.Fatalf("characterized ordering changed: %v", order)
	}
	stats := d.HoldingStats()
	if stats.DroppedPackets != 0 || stats.TransferredPackets != 1 {
		t.Fatal(stats)
	}
	t.Logf("CONFIRMED_OVERTAKING new packet precedes older funded exit: %v", order)
}
