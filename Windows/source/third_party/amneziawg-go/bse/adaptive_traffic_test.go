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

func TestAdaptiveTrafficCalibrationAndIdle(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := newAdaptiveTrafficDomain(func() (time.Time, error) { return now, nil }, [2]byte{})
	if err != nil {
		t.Fatal(err)
	}
	ok := func() error { return nil }
	for i := 0; i < 5; i++ {
		if err := d.TransmitTraffic(100000, 100000, false, nil, ok); err != nil {
			t.Fatal(err)
		}
		if d.TrafficState().Calibrated {
			t.Fatal("premature calibration")
		}
		now = now.Add(time.Second)
	}
	if err := d.TransmitTraffic(100000, 100000, false, nil, ok); err != nil {
		t.Fatal(err)
	}
	s := d.TrafficState()
	if !s.Calibrated || s.ObservedUsefulBytesPerSecond != 100000 || s.OptionalLimitBytesPerSecond != 5000 || s.Profile != 1 {
		t.Fatal(s)
	}
	now = now.Add(11 * time.Second)
	if err := d.TransmitTraffic(0, 100, true, nil, ok); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
	s = d.TrafficState()
	if s.ObservedUsefulBytesPerSecond != 0 || s.OptionalLimitBytesPerSecond != 0 || s.CreditHundredths != 0 {
		t.Fatal("stale idle estimate", s)
	}
}

func TestAdaptiveTrafficProfilesAndCeiling(t *testing.T) {
	for seed := byte(0); seed < 6; seed++ {
		now := time.Unix(100, 0)
		d, _ := newAdaptiveTrafficDomain(func() (time.Time, error) { return now, nil }, [2]byte{seed, seed})
		s := d.TrafficState()
		if s.Profile != seed%3 || s.CalibrationSeconds != 5+seed {
			t.Fatal(s)
		}
		p := d.AdaptiveCoverPolicy()
		if p.OneIn == 0 || p.MaxPadding > 512 {
			t.Fatal(p)
		}
		for i := 0; i < 25; i++ {
			before := d.TrafficState().OptionalLimitBytesPerSecond
			if err := d.TransmitTraffic(10000000, 10000000, false, nil, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			after := d.TrafficState().OptionalLimitBytesPerSecond
			if after > TrafficRateBytesPerSecond || after > before+max(uint64(64), before/4) {
				t.Fatal("rate jump", before, after)
			}
			now = now.Add(time.Second)
		}
		if d.TrafficState().Profile != 2 {
			t.Fatal("bulk not selected")
		}
	}
}

func TestAdaptiveTrafficExcludesCoverAndFailedData(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := newAdaptiveTrafficDomain(func() (time.Time, error) { return now, nil }, [2]byte{})
	ok := func() error { return nil }
	for i := 0; i < 20; i++ {
		_ = d.TransmitTraffic(0, 100000, false, nil, ok)
		_ = d.TransmitTraffic(100000, 100000, false, nil, func() error { return errors.New("failure") })
		_ = d.TransmitTraffic(0, 100, true, nil, ok)
		now = now.Add(time.Second)
	}
	s := d.TrafficState()
	if s.Calibrated || s.UsefulBytes != 0 || s.ObservedUsefulBytesPerSecond != 0 || s.OptionalAttemptedBytes != 0 {
		t.Fatal(s)
	}
}
