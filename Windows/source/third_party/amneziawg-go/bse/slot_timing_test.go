// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"testing"
	"time"
)

func TestSlotAdmissionTimingBuckets(t *testing.T) {
	var s SlotAdmissionTiming
	for _, delay := range []time.Duration{0, 100 * time.Microsecond, 250 * time.Microsecond, 500 * time.Microsecond, time.Millisecond, 2 * time.Millisecond} {
		s.record(delay)
	}
	if s.Samples != 6 || s.MaxNanoseconds != 2000000 || s.LatenessBuckets != ([6]uint64{1, 1, 1, 1, 1, 1}) || s.Overflow {
		t.Fatal(s)
	}
	s.Samples = ^uint64(0)
	s.LatenessBuckets[0] = ^uint64(0)
	s.record(0)
	if !s.Overflow || s.Samples != ^uint64(0) || s.LatenessBuckets[0] != ^uint64(0) {
		t.Fatal(s)
	}
}

func TestSlotAdmissionTimingPreservesSendAndClock(t *testing.T) {
	for _, fail := range []bool{false, true} {
		now := time.Unix(100, 0)
		d, _ := NewSendDomain(1000, now.Add(-time.Second))
		clockCalls := 0
		clock := func() time.Time { clockCalls++; return now }
		e, err := d.admitEpisode(admissionEpisode(), 0, 0, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		boom := errors.New("send failed")
		send := func() error {
			calls++
			if fail {
				return boom
			}
			return nil
		}
		if err := e.submit(0, 5, clock, nil, send); err != ErrSchedule || calls != 0 || d.SlotTiming().Samples != 0 {
			t.Fatal("early admission counted", err)
		}
		now = now.Add(time.Millisecond + 100*time.Microsecond)
		clockCalls = 0
		err = e.submit(0, 5, clock, nil, send)
		if fail && err != boom || !fail && err != nil || calls != 1 || clockCalls != 2 {
			t.Fatal(err, calls, clockCalls)
		}
		before := d.Observation()
		got := d.SlotTiming()
		if got.Samples != 1 || got.MaxNanoseconds != 100000 || got.LatenessBuckets[1] != 1 || clockCalls != 2 || before != d.Observation() {
			t.Fatal(got)
		}
		if err := e.Cancel(); err != nil {
			t.Fatal(err)
		}
	}
}
