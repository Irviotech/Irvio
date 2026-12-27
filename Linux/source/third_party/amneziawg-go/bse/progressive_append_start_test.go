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

func TestProgressiveAppendBeforeWorkerLaunch(t *testing.T) {
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	d, _ := NewSendDomain(1000, now.Add(-time.Second))
	plan := admissionEpisode()
	plan.slots = []Slot{{250 * time.Microsecond, 5}, {500 * time.Microsecond, 5}, {750 * time.Microsecond, 5}, {2 * time.Millisecond, 5}}
	e, err := d.admitEpisode(plan, time.Millisecond, 2, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.holdPacketsMode([][]byte{{1}, {2}}, time.Millisecond, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var run func()
	var sent []byte
	done := false
	err = e.startProgressiveHeld(context.Background(), h, []int{1, 1, 0, 0}, func(_ context.Context, slot Slot, packets [][]byte) (PreparedSlot, error) {
		return PreparedSlot{OuterBytes: slot.OuterBytes, Send: func() error {
			for _, p := range packets {
				sent = append(sent, p[0])
			}
			return nil
		}}, nil
	}, func(context.Context, [][]byte) error { t.Fatal("unexpected exit"); return ErrSchedule }, func(err error) {
		if err != nil {
			t.Fatal(err)
		}
		done = true
	}, clock, func(_ context.Context, _, _ <-chan struct{}, due time.Time) error { now = due; return nil }, func(f func()) { run = f })
	if err != nil || run == nil || e.running {
		t.Fatal("fixture did not defer launch", err)
	}
	window, ok := h.ProgressiveAppendWindow()
	if !ok || window.FirstSlot != 2 || len(window.Slots) != 1 || window.TotalSlots != 4 {
		t.Fatal(window, ok)
	}
	window.Slots[0].OuterBytes = 999
	if err := h.AppendProgressive([][]byte{{3}}, []int{0, 0, 1, 0}, 1); err != nil {
		t.Fatal("claimed worker rejected append", err)
	}
	run()
	if !done || string(sent) != string([]byte{1, 2, 3}) {
		t.Fatal("appended packet lost", sent, done)
	}
	state, err := d.State(now)
	if err != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil {
		t.Fatal("residue", state, err)
	}
}
