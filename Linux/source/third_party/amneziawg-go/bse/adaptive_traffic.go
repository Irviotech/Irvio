// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

// AdaptiveCover changes optional cover only; it never delays or fragments useful IP.
type AdaptiveCover struct {
	OneIn      uint8
	MaxPadding uint16
}

type adaptiveTraffic struct {
	samples                    [10]uint64
	index                      int
	started, tick, nextProfile time.Time
	profileInterval            time.Duration
}

func (t *trafficBudget) initAdaptive(seed [2]byte) {
	t.state.Profile = seed[0] % 3
	t.state.CalibrationSeconds = 5 + seed[1]%6
	t.state.OptionalLimitBytesPerSecond = [...]uint64{4096, 8192, 16384}[t.state.Profile]
	t.adaptive.profileInterval = time.Duration(45+seed[0]%31) * time.Second
}

// observeUseful counts only successful payload submits, capped against arithmetic overflow.
func (t *trafficBudget) observeUseful(now time.Time, useful uint64) {
	a := &t.adaptive
	if a.started.IsZero() {
		a.started, a.tick = now, now
	}
	sample := &a.samples[a.index]
	*sample += min(useful, maxCapacity-*sample)
}

// advanceAdaptive uses completed one-second bins, retaining at most ten seconds of history.
func (t *trafficBudget) advanceAdaptive(now time.Time) {
	a := &t.adaptive
	if a.started.IsZero() || now.Sub(a.tick) < time.Second {
		return
	}
	steps := int64(now.Sub(a.tick) / time.Second)
	var sum uint64
	if steps < 10 {
		for i := int64(1); i < steps; i++ {
			a.index = (a.index + 1) % len(a.samples)
			a.samples[a.index] = 0
		}
		for _, n := range a.samples {
			sum += n
		}
	} else {
		a.samples = [10]uint64{}
	}
	a.tick = a.tick.Add(time.Duration(steps) * time.Second)
	seconds := min(int64(10), int64(now.Sub(a.started)/time.Second))
	observed := sum / uint64(max(int64(1), seconds))
	a.index = (a.index + 1) % len(a.samples)
	a.samples[a.index] = 0
	if now.Sub(a.started) < time.Duration(t.state.CalibrationSeconds)*time.Second {
		return
	}
	previous := t.state.ObservedUsefulBytesPerSecond
	if !t.state.Calibrated || observed < previous {
		t.state.ObservedUsefulBytesPerSecond = observed
	} else {
		t.state.ObservedUsefulBytesPerSecond = (3*previous + observed) / 4
	}
	first := !t.state.Calibrated
	t.state.Calibrated = true
	target := min(TrafficRateBytesPerSecond, t.state.ObservedUsefulBytesPerSecond*TrafficPercent/100)
	current := t.state.OptionalLimitBytesPerSecond
	if target < current {
		t.state.OptionalLimitBytesPerSecond = target
		t.rate = min(t.rate, target)
	} else {
		t.state.OptionalLimitBytesPerSecond = min(target, current+max(uint64(64), current/4))
	}
	if first || !now.Before(a.nextProfile) {
		rate := t.state.ObservedUsefulBytesPerSecond
		switch {
		case rate < 8192:
			t.state.Profile = 0
		case rate < 131072:
			t.state.Profile = 1
		default:
			t.state.Profile = 2
		}
		a.nextProfile = now.Add(a.profileInterval)
	}
}

// AdaptiveCoverPolicy observes the shared domain without granting send permission.
func (d *SendDomain) AdaptiveCoverPolicy() AdaptiveCover {
	if !d.TrafficFunded() {
		return AdaptiveCover{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failure != nil {
		return AdaptiveCover{}
	}
	return [...]AdaptiveCover{{8, 128}, {4, 256}, {2, 512}}[d.traffic.state.Profile]
}
