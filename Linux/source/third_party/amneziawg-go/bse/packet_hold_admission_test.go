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

func TestPacketHoldRejectedTransmitPreservesOwnership(t *testing.T) {
	for _, outcome := range []string{"budget", "admission", "send", "bind_error", "expired"} {
		t.Run(outcome, func(t *testing.T) {
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			grant, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 0, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer grant.Cancel()
			held, err := grant.holdPackets([][]byte{{42}}, time.Millisecond, nil)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(500 * time.Microsecond)
			cost := uint64(5)
			denied := errors.New("denied")
			if outcome == "budget" {
				cost = 1000
			}
			if outcome == "expired" {
				now = now.Add(time.Millisecond)
				cost = 1000
			}
			attempted := 0
			err = d.transmitAdmitted(cost, clock, func() error {
				if outcome == "admission" {
					return denied
				}
				return nil
			}, func() error {
				attempted++
				if outcome == "bind_error" {
					return denied
				}
				return nil
			})
			reject := outcome == "budget" || outcome == "admission" || outcome == "expired"
			if reject && err == nil {
				t.Fatal("invalid attempt accepted")
			}
			if !reject && attempted != 1 || reject && attempted != 0 {
				t.Fatal("Bind attempts", attempted)
			}
			if outcome == "budget" || outcome == "admission" {
				select {
				case <-held.Done():
					t.Fatal("rejected attempt destroyed held data")
				default:
				}
				packets, takeErr := held.Take()
				if takeErr != nil || len(packets) != 1 || packets[0][0] != 42 {
					t.Fatal("ownership lost", packets, takeErr)
				}
				if stats := d.HoldingStats(); stats.DroppedPackets != 0 || stats.TransferredPackets != 1 {
					t.Fatal(stats)
				}
			} else {
				select {
				case <-held.Done():
				default:
					t.Fatal("actual send/expiry retained idle hold")
				}
				if _, err := held.Take(); err == nil {
					t.Fatal("double ownership")
				}
				if stats := d.HoldingStats(); stats.DroppedPackets != 1 || stats.TransferredPackets != 0 {
					t.Fatal(stats)
				}
			}
			if err := grant.Cancel(); err != nil {
				t.Fatal(err)
			}
			state, err := d.State(now)
			want := uint64(2955)
			if outcome == "send" || outcome == "bind_error" {
				want -= 500
			}
			if outcome == "expired" {
				want = 2915
			}
			if err != nil || state.ReservedHundredths != 0 || state.TokenHundredths != want {
				t.Fatal("budget accounting", state, want, err)
			}
		})
	}
}
