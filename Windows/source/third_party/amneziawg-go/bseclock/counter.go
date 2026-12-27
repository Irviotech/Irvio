// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bseclock

import (
	"errors"
	"math/bits"
	"sync"
	"time"
)

var ErrClock = errors.New("BSE high-resolution clock unavailable or out of range")

type counterClock struct {
	mu          sync.Mutex
	read        func() (int64, error)
	frequency   uint64
	start, last int64
	failure     error
}

func newCounterClock(frequency int64, read func() (int64, error)) (*counterClock, error) {
	if frequency <= 0 || read == nil {
		return nil, ErrClock
	}
	start, err := read()
	if err != nil {
		return nil, err
	}
	if start < 0 {
		return nil, ErrClock
	}
	return &counterClock{read: read, frequency: uint64(frequency), start: start, last: start}, nil
}

func counterDuration(ticks, frequency uint64) (time.Duration, error) {
	if frequency == 0 {
		return 0, ErrClock
	}
	hi, lo := bits.Mul64(ticks, uint64(time.Second))
	if hi >= frequency {
		return 0, ErrClock
	}
	ns, _ := bits.Div64(hi, lo, frequency)
	if ns > uint64(1<<63-1) {
		return 0, ErrClock
	}
	return time.Duration(ns), nil
}

// now uses a private epoch; values must never be mixed with wall-clock deadlines.
func (c *counterClock) now() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failure != nil {
		return time.Time{}, c.failure
	}
	tick, err := c.read()
	if err != nil {
		c.failure = err
		return time.Time{}, err
	}
	if tick < 0 || tick < c.last-1 {
		c.failure = ErrClock
		return time.Time{}, ErrClock
	}
	if tick < c.last {
		tick = c.last
	}
	elapsed, err := counterDuration(uint64(tick-c.start), c.frequency)
	if err != nil {
		c.failure = err
		return time.Time{}, err
	}
	c.last = tick
	return time.Unix(0, 0).Add(elapsed), nil
}
