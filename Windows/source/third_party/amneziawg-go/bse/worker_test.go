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

func TestWorkerSlotLifecycle(t *testing.T) {
	for _, failure := range []string{"", "prepare", "send", "admit", "cancel", "epoch", "late", "size"} {
		t.Run(failure, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			clock := func() time.Time { return now }
			e, err := d.admitEpisode(admissionEpisode(), 0, 0, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			prepared, released, sent := 0, 0, 0
			boom := errors.New("injected")
			prepare := func(ctx context.Context, s Slot) (PreparedSlot, error) {
				prepared++
				p := PreparedSlot{OuterBytes: s.OuterBytes, Release: func() { released++ }, Send: func() error {
					sent++
					if failure == "send" {
						return boom
					}
					return nil
				}}
				switch failure {
				case "prepare":
					return p, boom
				case "admit":
					p.Admit = func() error { return boom }
				case "cancel":
					cancel()
				case "epoch":
					if err := d.Reconfigure(2000, now); err != nil {
						t.Fatal(err)
					}
				case "late":
					now = now.Add(2 * time.Millisecond)
				case "size":
					p.OuterBytes++
				}
				return p, nil
			}
			wait := func(_ context.Context, _ <-chan struct{}, due time.Time) error { now = due; return nil }
			err = e.run(ctx, prepare, clock, wait)
			if (err == nil) != (failure == "") {
				t.Fatal(failure, err)
			}
			want := 1
			if failure == "" {
				want = 2
			}
			if prepared != want || released != want {
				t.Fatal("buffer lifetime", prepared, released)
			}
			wantSent := 0
			if failure == "" {
				wantSent = 2
			} else if failure == "send" {
				wantSent = 1
			}
			if sent != wantSent {
				t.Fatal("send count", sent)
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 {
				t.Fatal(state, err)
			}
			if e.Run(ctx, prepare) == nil {
				t.Fatal("replayed worker")
			}
		})
	}
}

func TestWorkerCancellationWakesWait(t *testing.T) {
	for _, mode := range []string{"context", "grant", "epoch"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			plan := admissionEpisode()
			plan.slots = []Slot{{After: time.Second, OuterBytes: 5}}
			e, err := d.AdmitEpisode(plan, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			waiting := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- e.run(ctx, func(context.Context, Slot) (PreparedSlot, error) {
					t.Error("prepared after cancellation")
					return PreparedSlot{}, ErrSchedule
				}, time.Now, func(ctx context.Context, done <-chan struct{}, due time.Time) error {
					close(waiting)
					return waitSlot(ctx, done, due)
				})
			}()
			<-waiting
			switch mode {
			case "context":
				cancel()
			case "grant":
				if err := e.Cancel(); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				if err := d.ReconfigureNow(2000); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("cancel succeeded")
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatal("worker did not wake")
			}
			state, err := d.StateNow()
			if err != nil || state.ReservedHundredths != 0 {
				t.Fatal(state, err)
			}
		})
	}
}
