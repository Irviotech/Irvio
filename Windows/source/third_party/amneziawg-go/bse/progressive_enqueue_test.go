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

func TestProgressiveEnqueueOwnership(t *testing.T) {
	for _, accept := range []bool{false, true} {
		t.Run(map[bool]string{false: "full-queue", true: "cancel-queued"}[accept], func(t *testing.T) {
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots = []Slot{{250 * time.Microsecond, 5}}
			e, err := d.admitEpisode(plan, 250*time.Microsecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.holdPacketsMode([][]byte{{1}}, 250*time.Microsecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var queued func()
			completed := 0
			err = e.EnqueueProgressiveHeldWithExit(ctx, h, []int{1},
				func(context.Context, Slot, [][]byte) (PreparedSlot, error) {
					t.Fatal("cancelled work prepared")
					return PreparedSlot{}, ErrSchedule
				},
				func(context.Context, [][]byte) error { t.Fatal("cancelled work sent"); return ErrSchedule },
				func(err error) {
					completed++
					if err == nil {
						t.Error("cancellation lost")
					}
				},
				func(run func()) bool {
					if accept {
						queued = run
					}
					return accept
				})
			if completed != 0 {
				t.Fatal("inline completion")
			}
			if accept {
				if err != nil || queued == nil {
					t.Fatal(err)
				}
				cancel()
				queued()
				if completed != 1 {
					t.Fatal("missing completion", completed)
				}
			} else if err != ErrSchedule || queued != nil || !e.closed {
				t.Fatal("rejected work retained ownership", err)
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil {
				t.Fatal("reservation/holding leak", state, err)
			}
		})
	}
}
