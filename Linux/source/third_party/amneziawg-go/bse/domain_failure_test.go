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

func TestDomainFailClosedConcurrent(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, now.Add(-time.Second))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = d.transmit(0, func() time.Time { return now }, func() error { return nil })
			}
		}()
	}
	d.FailClosed(nil)
	wg.Wait()
	if err := d.Transmit(0, func() error { t.Fatal("post-close send"); return nil }); !errors.Is(err, ErrDomainClosed) {
		t.Fatal(err)
	}
}

func TestDomainFailClosedDropsOwnedPackets(t *testing.T) {
	for _, displaced := range []bool{false, true} {
		now := time.Unix(100, 0)
		d, err := NewSendDomain(1_000_000, now.Add(-time.Second))
		if err != nil {
			t.Fatal(err)
		}
		clockFailed := false
		clock := func() time.Time {
			if clockFailed {
				panic("cleanup consulted failed clock")
			}
			return now
		}
		e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 100, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		h, err := e.holdPacketsMode([][]byte{{1, 2, 3}}, time.Millisecond, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		owned := h.packets[0]
		if displaced {
			d.mu.Lock()
			err = h.yieldLocked(now)
			d.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
		}
		clockFailed = true
		cause := errors.New("clock read failed")
		d.FailClosed(cause)
		d.FailClosed(errors.New("later failure"))
		if len(d.episodes) != 0 || d.held != nil || d.exitHeld != nil {
			t.Fatal("retained ownership")
		}
		for _, v := range owned {
			if v != 0 {
				t.Fatal("packet not cleared")
			}
		}
		select {
		case <-h.Done():
		default:
			t.Fatal("hold waiter not woken")
		}
		select {
		case <-e.done:
		default:
			t.Fatal("worker not woken")
		}
		if err := e.Cancel(); err != nil {
			t.Fatal(err)
		}
		if _, err := h.TakeExit(); err == nil {
			t.Fatal("closed domain handed out exit")
		}
		if err := d.Transmit(0, func() error { t.Fatal("send after failure"); return nil }); !errors.Is(err, cause) {
			t.Fatal(err)
		}
		if _, err := d.State(now.Add(time.Hour)); !errors.Is(err, ErrDomainClosed) || !errors.Is(err, cause) {
			t.Fatal(err)
		}
		if err := d.Reconfigure(2_000_000, now.Add(time.Hour)); !errors.Is(err, cause) {
			t.Fatal(err)
		}
		if !d.Accounting().Faulted || d.HoldingStats().DroppedPackets != 1 {
			t.Fatal(d.Accounting(), d.HoldingStats())
		}
		if d.budget.tokens != 0 || d.budget.reserved != 0 {
			t.Fatal("credit survived clock failure")
		}
	}
}

func TestDomainFailClosedInvalidatesReservation(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, now.Add(-time.Second))
	r, err := d.budget.Reserve(10, now)
	if err != nil {
		t.Fatal(err)
	}
	d.FailClosed(nil)
	if err := d.budget.Spend(r, 1, now); err == nil {
		t.Fatal("old grant accepted")
	}
	if err := d.budget.Release(r); err == nil {
		t.Fatal("old release accepted")
	}
	if _, err := d.budget.Reserve(0, now.Add(time.Hour)); !errors.Is(err, ErrDomainClosed) {
		t.Fatal(err)
	}
	if _, err := d.RetryDelay(0, now.Add(time.Hour)); !errors.Is(err, ErrDomainClosed) {
		t.Fatal(err)
	}
}
