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

func TestOwnerSlotPreservesRemainingHold(t *testing.T) {
	for _, mode := range []string{"continue", "deadline", "send-error"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Unix(100, 0)
			now := start
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots[0].After = 250 * time.Microsecond
			plan.slots[1].After = 750 * time.Microsecond
			plan.slots = append(plan.slots, Slot{After: 2 * time.Millisecond, OuterBytes: 5})
			e, err := d.admitEpisode(plan, time.Millisecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Cancel()
			h, err := e.holdPacketsMode([][]byte{{1}, {2}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			now = start.Add(250 * time.Microsecond)
			first, err := h.TakePrefix(1)
			if err != nil {
				t.Fatal(err)
			}
			err = e.submit(0, 5, clock, nil, func() error {
				if d.budget.hold != nil {
					t.Fatal("Bind time charged as intentional idle")
				}
				if mode == "deadline" {
					now = start.Add(time.Millisecond)
				} else {
					now = now.Add(100 * time.Microsecond)
				}
				if mode == "send-error" {
					return ErrSchedule
				}
				return nil
			})
			if first[0][0] != 1 {
				t.Fatal("transferred data changed")
			}
			switch mode {
			case "continue":
				if err != nil || d.held != h || d.budget.hold == nil || d.budget.hold.until != start.Add(time.Millisecond) || d.budget.hold.start != now {
					t.Fatal("remaining hold lost", err)
				}
				now = now.Add(50 * time.Microsecond)
				if _, err := d.State(now); err != nil || d.budget.hold.charged != 5 {
					t.Fatal("incorrect resumed Q", err)
				}
				now = start.Add(750 * time.Microsecond)
				rest, err := h.Take()
				if err != nil || len(rest) != 1 || rest[0][0] != 2 {
					t.Fatal(rest, err)
				}
				if err := e.submit(1, 5, clock, nil, func() error { return nil }); err != nil {
					t.Fatal(err)
				}
			case "deadline":
				if err != ErrHoldDeadline {
					t.Fatal(err)
				}
				rest, err := h.TakeExit()
				if err != nil || len(rest) != 1 || rest[0][0] != 2 {
					t.Fatal("deadline exit lost remainder", rest, err)
				}
			case "send-error":
				if err != ErrSchedule || d.held != nil || d.exitHeld != nil || d.HoldingStats().DroppedPackets != 1 {
					t.Fatal("failed send retained queue", err)
				}
			}
		})
	}
}
