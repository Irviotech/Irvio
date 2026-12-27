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

func TestPartialHoldRetainsDeadlineAndOwnership(t *testing.T) {
	for _, mode := range []string{"finish", "expire", "cancel", "epoch"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 3, func() time.Time { return now }, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Cancel()
			h, err := e.holdPacketsMode([][]byte{{1}, {2}, {3}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			deadline := h.until
			remaining := h.packets[1]
			for _, invalid := range []int{-1, 0, 4} {
				if _, err := h.TakePrefix(invalid); err != ErrReservation {
					t.Fatal("invalid prefix accepted", invalid, err)
				}
			}
			now = now.Add(250 * time.Microsecond)
			first, err := h.TakePrefix(1)
			if err != nil || len(first) != 1 || first[0][0] != 1 || len(h.packets) != 2 || h.until != deadline || d.held != h {
				t.Fatal("partial ownership", first, err)
			}
			select {
			case <-h.Done():
				t.Fatal("remaining hold ended early")
			default:
			}
			if _, err := d.State(now); err != nil {
				t.Fatal(err)
			}
			if d.budget.hold == nil || d.budget.hold.until != deadline || d.budget.hold.charged != 25 {
				t.Fatal("partial take stopped funded Q or reset deadline", d.budget.hold)
			}
			switch mode {
			case "finish":
				now = now.Add(250 * time.Microsecond)
				rest, err := h.TakePrefix(2)
				if err != nil || len(rest) != 2 || rest[0][0] != 2 || rest[1][0] != 3 {
					t.Fatal(rest, err)
				}
			case "expire":
				now = deadline
				if _, err := h.TakePrefix(1); err != ErrHoldDeadline {
					t.Fatal(err)
				}
				rest, err := h.TakeExit()
				if err != nil || len(rest) != 2 || rest[0][0] != 2 || rest[1][0] != 3 {
					t.Fatal("replayed or lost prefix", rest, err)
				}
			case "cancel":
				if err := e.Cancel(); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				if err := d.Reconfigure(2000, now); err != nil {
					t.Fatal(err)
				}
			}
			if first[0][0] != 1 {
				t.Fatal("transferred prefix cleared by hold cleanup")
			}
			if (mode == "cancel" || mode == "epoch") && remaining[0] != 0 {
				t.Fatal("owned remainder not cleared")
			}
			if d.held != nil || d.exitHeld != nil {
				t.Fatal("retained batch")
			}
			select {
			case <-h.Done():
			default:
				t.Fatal("hold never completed")
			}
			stats := d.HoldingStats()
			if stats.TransferredPackets+stats.DroppedPackets != 3 {
				t.Fatal("ownership counted twice", stats)
			}
			if _, err := h.Take(); err != ErrReservation {
				t.Fatal("batch replay", err)
			}
		})
	}
}
