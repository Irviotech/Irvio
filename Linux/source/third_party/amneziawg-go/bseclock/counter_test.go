// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bseclock

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestCounterConversion(t *testing.T) {
	for _, v := range []struct {
		ticks, freq uint64
		want        time.Duration
		bad         bool
	}{{1, 100000000, 10, false}, {1, 3, 333333333, false}, {300000000, 100000000, 3 * time.Second, false}, {1, 0, 0, true}, {^uint64(0), 1, 0, true}} {
		got, err := counterDuration(v.ticks, v.freq)
		if (err != nil) != v.bad || (!v.bad && got != v.want) {
			t.Fatal(v, got, err)
		}
	}
}

func TestCounterFailureAndOneTickTolerance(t *testing.T) {
	tick := int64(100)
	c, err := newCounterClock(100000000, func() (int64, error) { return tick, nil })
	if err != nil {
		t.Fatal(err)
	}
	tick = 150
	a, err := c.now()
	if err != nil {
		t.Fatal(err)
	}
	if a.Sub(time.Unix(0, 0)) != 500*time.Nanosecond {
		t.Fatal(a)
	}
	tick = 149
	b, err := c.now()
	if err != nil || !a.Equal(b) {
		t.Fatal(b, err)
	}
	tick = 148
	if _, err := c.now(); !errors.Is(err, ErrClock) {
		t.Fatal(err)
	}
	tick = 1000
	if _, err := c.now(); !errors.Is(err, ErrClock) {
		t.Fatal("failure did not latch", err)
	}
}

func TestCounterReadFailure(t *testing.T) {
	failure := errors.New("counter read failed")
	fail := false
	c, err := newCounterClock(100, func() (int64, error) {
		if fail {
			return 0, failure
		}
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fail = true
	if _, err := c.now(); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	fail = false
	if _, err := c.now(); !errors.Is(err, failure) {
		t.Fatal("silently recovered clock", err)
	}
}

func TestCounterConcurrentReads(t *testing.T) {
	var tick int64
	c, err := newCounterClock(100000000, func() (int64, error) { tick++; return tick, nil })
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var before time.Time
			for j := 0; j < 1000; j++ {
				now, err := c.now()
				if err != nil || now.Before(before) {
					t.Error(now, err)
					return
				}
				before = now
			}
		}()
	}
	wg.Wait()
}

func TestNativeMonotonicSamples(t *testing.T) {
	before, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	positive, zero := 0, 0
	for i := 0; i < 10000; i++ {
		now, err := Now()
		if err != nil || now.Before(before) {
			t.Fatal(now, err)
		}
		if now.Equal(before) {
			zero++
		} else {
			positive++
		}
		before = now
	}
	if positive == 0 {
		t.Fatal("clock did not advance")
	}
	t.Logf("BSE_NATIVE_CLOCK samples=10000 positive=%d zero=%d", positive, zero)
}
