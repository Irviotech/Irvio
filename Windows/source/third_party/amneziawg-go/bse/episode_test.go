// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func admissionEpisode() Episode {
	return Episode{mode: Active, maxHold: time.Millisecond, slots: []Slot{{time.Millisecond, 5}, {2 * time.Millisecond, 5}}}
}

func TestEpisodeAdmissionAndSingleUse(t *testing.T) {
	start := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, start)
	clock := func() time.Time { return start }
	if _, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 2, clock, nil); !errors.Is(err, ErrBudget) {
		t.Fatal("unfunded plan", err)
	}
	start = start.Add(300 * time.Millisecond)
	e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 2, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := d.State(start)
	if s.TokenHundredths != 3000 || s.ReservedHundredths != 1300 {
		t.Fatal("reservation minted credit", s)
	}
	if err := d.transmit(18, clock, func() error { t.Fatal("spent reserved credit"); return nil }); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
	i, slot, due, ok := e.Due()
	if !ok || i != 0 || slot.OuterBytes != 5 || !due.Equal(start.Add(time.Millisecond)) {
		t.Fatal("slot anchor")
	}
	calls := 0
	send := func() error { calls++; return nil }
	if e.submit(0, 3, clock, nil, send) == nil || calls != 0 {
		t.Fatal("early send")
	}
	start = due
	if err := e.submit(0, 3, clock, nil, send); err != nil || calls != 1 {
		t.Fatal(err)
	}
	if e.submit(0, 3, clock, nil, send) == nil || calls != 1 {
		t.Fatal("slot replay")
	}
	copy := *e
	if copy.Cancel() == nil {
		t.Fatal("copied grant accepted")
	}
	if err := e.Cancel(); err != nil {
		t.Fatal(err)
	}
	s, _ = d.State(start)
	if s.TokenHundredths != 2700 || s.ReservedHundredths != 0 {
		t.Fatal("spent bytes refunded", s)
	}
	if err := e.Cancel(); err != nil {
		t.Fatal("non-idempotent cancel", err)
	}
}

func TestEpisodeFailureAndReconfiguration(t *testing.T) {
	for _, mode := range []string{"send-error", "admit-error", "reconfigure", "late"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, start.Add(-time.Second))
			now := start
			clock := func() time.Time { return now }
			e, err := d.admitEpisode(admissionEpisode(), 0, 0, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Millisecond)
			calls := 0
			boom := errors.New("injected")
			var admit func() error
			send := func() error { calls++; return nil }
			switch mode {
			case "send-error":
				send = func() error { calls++; return boom }
			case "admit-error":
				admit = func() error { return boom }
			case "reconfigure":
				if err := d.Reconfigure(2000, now); err != nil {
					t.Fatal(err)
				}
			case "late":
				now = start.Add(4 * time.Millisecond)
			}
			if err := e.submit(0, 5, clock, admit, send); err == nil {
				t.Fatal("failed operation accepted")
			}
			_, _, _, ok := e.Due()
			if ok {
				t.Fatal("failed episode retained")
			}
			s, _ := d.State(now)
			want := uint64(3000)
			if mode == "send-error" {
				want = 2500
				if calls != 1 {
					t.Fatal(calls)
				}
			} else if calls != 0 {
				t.Fatal("unexpected submit")
			}
			if s.TokenHundredths != want || s.ReservedHundredths != 0 {
				t.Fatal(s, want)
			}
		})
	}
}

func TestEpisodeIndependentExpiry(t *testing.T) {
	d, _ := NewSendDomain(1000, time.Now().Add(-time.Second))
	e, err := d.AdmitEpisode(admissionEpisode(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		_, _, _, active := e.Due()
		if !active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("episode did not expire without events")
		}
		time.Sleep(time.Millisecond)
	}
	s, err := d.StateNow()
	if err != nil || s.ReservedHundredths != 0 {
		t.Fatal(s, err)
	}
}

func TestEpisodeCapacityAndOwnership(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(100000, now.Add(-time.Second))
	clock := func() time.Time { return now }
	plan := admissionEpisode()
	var grants []*ReservedEpisode
	for i := 0; i < maxReservedEpisodes; i++ {
		e, err := d.admitEpisode(plan, 0, 0, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		grants = append(grants, e)
	}
	if _, err := d.admitEpisode(plan, 0, 0, clock, nil); err == nil {
		t.Fatal("unbounded grants")
	}
	plan.slots[0].OuterBytes = 100
	if err := d.Reconfigure(100000, now); err != nil {
		t.Fatal(err)
	}
	_, slot, _, active := grants[0].Due()
	if !active || slot.OuterBytes != 5 {
		t.Fatal("same capacity or caller mutation changed grant")
	}
	for _, e := range grants {
		if err := e.Cancel(); err != nil {
			t.Fatal(err)
		}
	}
	state, err := d.State(now)
	if err != nil || state.ReservedHundredths != 0 {
		t.Fatal(state, err)
	}
}

func TestEpisodeConcurrentEpochAndCancellation(t *testing.T) {
	for iteration := 0; iteration < 100; iteration++ {
		start := time.Unix(100, 0)
		d, _ := NewSendDomain(1000, start.Add(-time.Second))
		e, err := d.admitEpisode(admissionEpisode(), 0, 0, func() time.Time { return start }, nil)
		if err != nil {
			t.Fatal(err)
		}
		now := start.Add(time.Millisecond)
		var wg sync.WaitGroup
		wg.Add(3)
		calls := 0
		go func() {
			defer wg.Done()
			_ = e.submit(0, 5, func() time.Time { return now }, nil, func() error { calls++; return nil })
		}()
		go func() { defer wg.Done(); _ = e.Cancel() }()
		go func() {
			defer wg.Done()
			if err := d.Reconfigure(2000, now); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		if calls > 1 {
			t.Fatal("duplicate send")
		}
		if err := e.submit(0, 5, func() time.Time { return now }, nil, func() error { t.Fatal("stale grant sent"); return nil }); err == nil {
			t.Fatal("stale grant accepted")
		}
		s, err := d.State(now)
		if err != nil || s.ReservedHundredths != 0 || s.TokenHundredths != uint64(3000-calls*500) {
			t.Fatal(s, err, calls)
		}
	}
}
