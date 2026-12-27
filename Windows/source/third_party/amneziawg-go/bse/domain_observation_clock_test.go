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

func TestDomainObservationClockUnderLock(t *testing.T) {
	for _, change := range []bool{false, true} {
		t.Run(map[bool]string{false: "state", true: "capacity"}[change], func(t *testing.T) {
			start := time.Unix(100, 0)
			d, _ := NewSendDomain(1000, start)
			stale, latest := start.Add(time.Second), start.Add(2*time.Second)
			if err := d.transmit(10, func() time.Time { return latest }, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			if change {
				if err := d.Reconfigure(100, stale); err == nil {
					t.Fatal("explicit stale capacity timestamp silently accepted")
				}
			} else if _, err := d.State(stale); err == nil {
				t.Fatal("explicit stale observation silently accepted")
			}
			samples := 0
			clock := func() time.Time {
				samples++
				if d.mu.TryLock() {
					d.mu.Unlock()
					t.Error("clock sampled before acquiring submit lock")
				}
				return latest
			}
			if change {
				if err := d.reconfigure(100, clock); err != nil {
					t.Fatal(err)
				}
			} else if _, err := d.state(clock); err != nil {
				t.Fatal(err)
			}
			state, err := d.State(latest)
			want, epoch := uint64(2000), uint64(1)
			if change {
				want, epoch = 300, 2
			}
			if err != nil || samples != 1 || state.TokenHundredths != want || state.Epoch != epoch || state.ReservedHundredths != 0 {
				t.Fatal("observation minted credit or changed epoch incorrectly", samples, state, err)
			}
		})
	}
}

func TestDomainNowObservationAndCapacity(t *testing.T) {
	d, err := NewSendDomain(1000, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ReconfigureNow(100); err != nil {
		t.Fatal(err)
	}
	s, err := d.StateNow()
	if err != nil || s.Epoch != 2 || s.CapacityBytesPerSecond != 100 || s.TokenHundredths > 300 {
		t.Fatal(s, err)
	}
}

func TestDomainNowConcurrentObservationAndCapacity(t *testing.T) {
	d, err := NewSendDomain(1000, time.Now().Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				switch worker % 3 {
				case 0:
					if err := d.Transmit(1, func() error { return nil }); err != nil && !errors.Is(err, ErrBudget) {
						t.Error("concurrent send", err)
					}
				case 1:
					if err := d.ReconfigureNow(uint64(1000 + 1000*(i%2))); err != nil {
						t.Error("concurrent capacity", err)
					}
				case 2:
					s, err := d.StateNow()
					if err != nil || s.TokenHundredths > 3*s.CapacityBytesPerSecond {
						t.Error("concurrent observation", s, err)
					}
				}
			}
		}(worker)
	}
	wg.Wait()
	s, err := d.StateNow()
	if err != nil || s.ReservedHundredths != 0 {
		t.Fatal("concurrent observation retained reservations", s, err)
	}
}
