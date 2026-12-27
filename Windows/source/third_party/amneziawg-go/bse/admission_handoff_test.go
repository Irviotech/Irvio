// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestAdmissionDelayPreservesCallerOwnership(t *testing.T) {
	for _, boundary := range []string{"before-hold", "before-claim", "holding-expired"} {
		t.Run(boundary, func(t *testing.T) {
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			d, err := NewSendDomain(1000, now.Add(-time.Second))
			if err != nil {
				t.Fatal(err)
			}
			plan := admissionEpisode()
			plan.slots = []Slot{{250 * time.Microsecond, 5}}
			e, err := d.admitEpisode(plan, 250*time.Microsecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			original := [][]byte{{11}, {22}, {33}}
			var held *PacketHold
			var copyRefs [][]byte
			if boundary == "before-hold" {
				now = now.Add(4 * time.Millisecond)
				e.expire()
				if _, err := e.holdPacketsMode(original, 250*time.Microsecond, nil, true); err == nil {
					t.Fatal("expired reservation accepted holding")
				}
			} else {
				held, err = e.holdPacketsMode(original, 250*time.Microsecond, nil, true)
				if err != nil {
					t.Fatal(err)
				}
				copyRefs = append(copyRefs, held.packets...)
				if boundary == "before-claim" {
					now = now.Add(4 * time.Millisecond)
					e.expire()
				} else {
					now = now.Add(250 * time.Microsecond)
					if _, err := held.TakePrefix(1); err != ErrHoldDeadline {
						t.Fatal("holding deadline not enforced", err)
					}
				}
			}
			var queued func()
			sends, done := 0, 0
			var delivered []byte
			prepare := func(context.Context, Slot, [][]byte) (PreparedSlot, error) {
				t.Fatal("expired useful batch prepared as cover slot")
				return PreparedSlot{}, ErrSchedule
			}
			exit := func(_ context.Context, packets [][]byte) error {
				return e.SubmitExit(3, nil, func() error {
					sends++
					for _, p := range packets {
						delivered = append(delivered, p...)
					}
					return nil
				})
			}
			wait := func(_ context.Context, _ <-chan struct{}, holdDone <-chan struct{}, _ time.Time) error {
				select {
				case <-holdDone:
					return ErrHoldDeadline
				default:
					t.Fatal("expired batch has no immediate wakeup")
					return ErrSchedule
				}
			}
			err = e.startProgressiveHeld(context.Background(), held, []int{3}, prepare, exit, func(err error) {
				done++
				if err != nil {
					t.Error(err)
				}
			}, clock, wait, func(run func()) { queued = run })
			if boundary == "holding-expired" {
				if err != nil || queued == nil {
					t.Fatal("paid exit lost before watchdog", err)
				}
				queued()
				if done != 1 {
					t.Fatal("worker completion missing")
				}
			} else {
				if err == nil || queued != nil || done != 0 {
					t.Fatal("failed claim launched worker", err)
				}
				if err := e.Cancel(); err != nil {
					t.Fatal(err)
				}
				if err := d.transmit(3, clock, func() error {
					sends++
					for _, p := range original {
						delivered = append(delivered, p...)
					}
					return nil
				}); err != nil {
					t.Fatal("ordinary budgeted fallback failed", err)
				}
			}
			if sends != 1 || !bytes.Equal(delivered, []byte{11, 22, 33}) {
				t.Fatal("loss or duplicate", sends, delivered)
			}
			for i, p := range original {
				if p[0] != byte((i+1)*11) {
					t.Fatal("scheduler modified caller's original")
				}
			}
			for _, p := range copyRefs {
				if p[0] != 0 {
					t.Fatal("scheduler copy retained plaintext")
				}
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil || len(d.episodes) != 0 {
				t.Fatal("admission handoff retained resources", state, err)
			}
		})
	}
}
