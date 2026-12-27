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

func idleEpisode(rate uint64) Episode {
	return Episode{mode: Idle, idleRate: rate, maxHold: time.Millisecond, slots: []Slot{{time.Millisecond, 100}}}
}

func TestIdleQuotaDoubleAdmissionAndSpend(t *testing.T) {
	for _, bindFailure := range []bool{false, true} {
		now := time.Unix(100, 0)
		d, _ := NewSendDomain(100000, now.Add(-time.Second))
		if err := d.ConfigureIdle(1000, now); err != nil {
			t.Fatal(err)
		}
		clock := func() time.Time { return now }
		if _, err := d.admitEpisode(idleEpisode(1000), 0, 0, clock, nil); !errors.Is(err, ErrBudget) {
			t.Fatal("initial idle credit", err)
		}
		main, _ := d.State(now)
		if main.ReservedHundredths != 0 {
			t.Fatal("dual reservation rollback", main)
		}
		now = now.Add(100 * time.Millisecond)
		e, err := d.admitEpisode(idleEpisode(1000), 0, 0, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.admitEpisode(idleEpisode(1000), 0, 0, clock, nil); !errors.Is(err, ErrBudget) {
			t.Fatal("per-peer duplicated idle quota", err)
		}
		now = now.Add(time.Millisecond)
		if err := e.submit(0, 99, clock, nil, func() error { t.Fatal("idle used useful credit"); return nil }); err == nil {
			t.Fatal("discounted idle")
		}
		failure := errors.New("Bind failure")
		calls := 0
		err = e.submit(0, 100, clock, nil, func() error {
			calls++
			if bindFailure {
				return failure
			}
			return nil
		})
		if calls != 1 || bindFailure && !errors.Is(err, failure) || !bindFailure && err != nil {
			t.Fatal(calls, err)
		}
		state, err := d.IdleState(now)
		if err != nil || state.TokenHundredths != 100 || state.ReservedHundredths != 0 {
			t.Fatal("idle accounting", state, err)
		}
		main, _ = d.State(now)
		if main.ReservedHundredths != 0 {
			t.Fatal("main reservation retained")
		}
	}
}

func TestIdleQuotaReconfigurationDoesNotMint(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(100000, now.Add(-time.Second))
	d.ConfigureIdle(1000, now)
	now = now.Add(100 * time.Millisecond)
	e, err := d.admitEpisode(idleEpisode(1000), 0, 0, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ConfigureIdle(1000, now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, active := e.Due(); !active {
		t.Fatal("same rate cancelled grant")
	}
	if err := d.ConfigureIdle(2000, now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, active := e.Due(); active {
		t.Fatal("changed rate retained old grant")
	}
	state, _ := d.IdleState(now)
	if state.TokenHundredths != 10000 || state.ReservedHundredths != 0 {
		t.Fatal("rate change minted tokens", state)
	}
	e, err = d.admitEpisode(idleEpisode(2000), 0, 0, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Reconfigure(200000, now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, active := e.Due(); active {
		t.Fatal("capacity change retained grant")
	}
	state, _ = d.IdleState(now)
	if state.TokenHundredths != 10000 || state.ReservedHundredths != 0 {
		t.Fatal("capacity change reset quota", state)
	}
	if err := d.ConfigureIdle(0, now); err != nil {
		t.Fatal(err)
	}
	if err := d.ConfigureIdle(1000, now.Add(-time.Second)); err != ErrBudgetTime {
		t.Fatal("backdated quota", err)
	}
	if err := d.ConfigureIdle(1000, now); err != nil {
		t.Fatal(err)
	}
	state, _ = d.IdleState(now)
	if state.TokenHundredths != 0 {
		t.Fatal("disable/enable minted credit", state)
	}
}

func TestIdleQuotaBurstAndFractionalRefill(t *testing.T) {
	now := time.Unix(100, 0)
	for _, rate := range []uint64{1, 1000, maxCapacity} {
		q := &idleQuota{rate: rate, last: now}
		for i := 1; i <= 1000; i++ {
			if err := q.advance(now.Add(time.Duration(i) * time.Microsecond)); err != nil {
				t.Fatal(err)
			}
		}
		expected := rate * budgetScale / 1000
		if q.tokens != expected {
			t.Fatal("fractional refill", rate, q.tokens, expected)
		}
		q.advance(now.Add(10 * time.Second))
		if q.tokens != rate*budgetScale {
			t.Fatal("unbounded burst")
		}
		if err := q.advance(now); err != ErrBudgetTime {
			t.Fatal(err)
		}
	}
}

func TestIdleQuotaConcurrentSharedAdmission(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(100000, now.Add(-time.Second))
	if err := d.ConfigureIdle(1000, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	grants := make(chan *ReservedEpisode, 32)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e, err := d.admitEpisode(idleEpisode(1000), 0, 0, func() time.Time { return now }, nil)
			if err == nil {
				grants <- e
			} else if !errors.Is(err, ErrBudget) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(grants)
	if len(grants) != 10 {
		t.Fatalf("shared burst admitted %d grants", len(grants))
	}
	for e := range grants {
		if err := e.Cancel(); err != nil {
			t.Fatal(err)
		}
	}
	state, err := d.IdleState(now)
	if err != nil || state.ReservedHundredths != 0 || state.TokenHundredths != 100000 {
		t.Fatal(state, err)
	}
}

func TestIdleQuotaYieldsToUsefulHold(t *testing.T) {
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	d, _ := NewSendDomain(100000, now.Add(-time.Second))
	if err := d.ConfigureIdle(1000, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	idle, err := d.admitEpisode(idleEpisode(1000), 0, 0, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	active := idleEpisode(0)
	active.mode = Active
	useful, err := d.admitEpisode(active, time.Millisecond, 0, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer useful.Cancel()
	if _, err := useful.holdPackets([][]byte{{42}}, time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.admitEpisode(idleEpisode(1000), 0, 0, clock, nil); err != ErrSchedule {
		t.Fatal(err)
	}
	now = now.Add(time.Millisecond)
	if err := idle.submit(0, 100, clock, nil, func() error { t.Fatal("cover displaced useful hold"); return nil }); err != ErrSchedule {
		t.Fatal(err)
	}
	state, err := d.IdleState(now)
	if err != nil || state.ReservedHundredths != 0 || state.TokenHundredths != 100000 {
		t.Fatal(state, err)
	}
}
