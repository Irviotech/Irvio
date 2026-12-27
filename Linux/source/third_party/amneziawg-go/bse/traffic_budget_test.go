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

func TestTrafficFundedBudget(t *testing.T) {
	now := time.Unix(100, 0)
	d, err := newTrafficFundedDomain(func() (time.Time, error) { return now, nil })
	if err != nil {
		t.Fatal(err)
	}
	sends := 0
	send := func() error { sends++; return nil }
	now = now.Add(time.Hour)
	if err := d.TransmitTraffic(0, 100, true, nil, send); !errors.Is(err, ErrBudget) || sends != 0 {
		t.Fatal("time minted cover", err)
	}
	if err := d.TransmitTraffic(0, 200, false, nil, send); err != nil {
		t.Fatal("service blocked", err)
	}
	if d.TrafficState().CreditHundredths != 0 {
		t.Fatal("service funded cover")
	}
	if err := d.TransmitTraffic(2000, 2100, false, nil, send); err != nil {
		t.Fatal(err)
	}
	if err := d.TransmitTraffic(0, 100, true, nil, send); err != nil {
		t.Fatal(err)
	}
	if err := d.TransmitTraffic(0, 1, true, nil, send); !errors.Is(err, ErrBudget) {
		t.Fatal("overhead cap", err)
	}
	if d.TrafficState().OptionalAttemptedBytes != 100 {
		t.Fatal(d.TrafficState())
	}
	if err := d.TransmitTraffic(2000, 2100, false, nil, send); err != nil {
		t.Fatal(err)
	}
	now = now.Add(TrafficIdleExpiry)
	if err := d.TransmitTraffic(0, 1, true, nil, send); !errors.Is(err, ErrBudget) {
		t.Fatal("idle accumulation", err)
	}
}

func TestTrafficFundedFailureAndBurst(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := newTrafficFundedDomain(func() (time.Time, error) { return now, nil })
	ok := func() error { return nil }
	failure := errors.New("bind failed")
	if err := d.TransmitTraffic(100000, 100100, false, nil, func() error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if d.TrafficState().UsefulBytes != 0 || d.TrafficState().CreditHundredths != 0 {
		t.Fatal("failed submit funded cover")
	}
	d, _ = newAdaptiveTrafficDomain(func() (time.Time, error) { return now, nil }, [2]byte{})
	now = now.Add(time.Second)
	if err := d.TransmitTraffic(^uint64(0), 1, false, nil, ok); err != nil {
		t.Fatal(err)
	}
	if d.TrafficState().CreditHundredths != TrafficBurstBytes*100 {
		t.Fatal("overflow or burst cap")
	}
	if err := d.TransmitTraffic(0, TrafficBurstBytes, true, nil, ok); err != nil {
		t.Fatal(err)
	}
	if err := d.TransmitTraffic(100000, 100100, false, nil, ok); err != nil {
		t.Fatal(err)
	}
	if err := d.TransmitTraffic(0, 1, true, nil, ok); !errors.Is(err, ErrBudget) {
		t.Fatal("rate cap bypass")
	}
	if err := d.TransmitTraffic(1, 1, true, nil, ok); !errors.Is(err, ErrBudget) {
		t.Fatal("cover self funding")
	}
}
