// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"errors"
	"github.com/amnezia-vpn/amneziawg-go/v3/bseclock"
	"os"
	"testing"
	"time"
)

func TestSlotWaitRechecksEarlyWake(t *testing.T) {
	now := time.Unix(100, 0)
	due := now.Add(100 * time.Microsecond)
	waits := 0
	err := waitHeldSlotChecked(context.Background(), nil, nil, due,
		func() (time.Time, error) { return now, nil },
		func(_ context.Context, _, _ <-chan struct{}, remaining time.Duration) error {
			if remaining != due.Sub(now) {
				t.Fatal("wrong remaining delay")
			}
			waits++
			now = now.Add(25 * time.Microsecond)
			return nil
		})
	if err != nil || waits != 4 || now.Before(due) {
		t.Fatal(waits, now, err)
	}
}

func TestSlotWaitFaultAfterWake(t *testing.T) {
	now := time.Unix(100, 0)
	cause := errors.New("clock failed on wake")
	reads := 0
	err := waitHeldSlotChecked(context.Background(), nil, nil, now.Add(time.Millisecond),
		func() (time.Time, error) {
			reads++
			if reads > 1 {
				return time.Time{}, cause
			}
			return now, nil
		},
		func(context.Context, <-chan struct{}, <-chan struct{}, time.Duration) error { return nil })
	if !errors.Is(err, cause) || reads != 2 {
		t.Fatal(reads, err)
	}
}

func TestSlotWaitCancelAfterWake(t *testing.T) {
	now := time.Unix(100, 0)
	done := make(chan struct{})
	err := waitHeldSlotChecked(context.Background(), done, nil, now.Add(time.Millisecond),
		func() (time.Time, error) { return now, nil },
		func(context.Context, <-chan struct{}, <-chan struct{}, time.Duration) error { close(done); return nil })
	if err != ErrReservation {
		t.Fatal(err)
	}
}

func TestPlatformTimerClockCharacterization(t *testing.T) {
	if os.Getenv("IRVIO_BSE_CLOCK_STUDY") != "1" {
		t.Skip("opt-in platform timer characterization")
	}
	early := 0
	for i := 0; i < 512; i++ {
		start, err := bseclock.Now()
		if err != nil {
			t.Fatal(err)
		}
		<-time.After(250 * time.Microsecond)
		end, err := bseclock.Now()
		if err != nil {
			t.Fatal(err)
		}
		if end.Sub(start) < 250*time.Microsecond {
			early++
		}
	}
	t.Logf("TIMER_QPC_CHARACTERIZATION trials=512 requested_us=250 early=%d", early)
}
