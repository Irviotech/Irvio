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

func TestSendDomainCombinedAdmission(t *testing.T) {
	start := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, start)
	now := start
	admissions, sends := 0, 0
	denied := errors.New("service limit")
	admit := func() error { admissions++; return denied }
	send := func() error { sends++; return nil }
	if err := d.transmitAdmitted(10, func() time.Time { return now }, admit, send); !errors.Is(err, ErrBudget) || admissions != 0 || sends != 0 {
		t.Fatal("budget rejection consumed service admission")
	}
	now = start.Add(time.Second)
	if err := d.transmitAdmitted(10, func() time.Time { return now }, admit, send); !errors.Is(err, denied) || admissions != 1 || sends != 0 {
		t.Fatal("service rejection reached submit")
	}
	s, err := d.State(now)
	if err != nil || s.TokenHundredths != 3000 || s.ReservedHundredths != 0 {
		t.Fatal("service rejection spent or stranded budget", s, err)
	}
	if err := d.transmitAdmitted(10, func() time.Time { return now }, func() error { admissions++; return nil }, send); err != nil || admissions != 2 || sends != 1 {
		t.Fatal("joint admission failed", err)
	}
}

func TestSendDomainAdmissionElapsedHolding(t *testing.T) {
	for _, delay := range []time.Duration{500 * time.Microsecond, 2 * time.Millisecond} {
		t.Run(delay.String(), func(t *testing.T) {
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			d, _ := NewSendDomain(10000, now.Add(-time.Second))
			e, err := d.admitEpisode(admissionEpisode(), time.Millisecond, 3, clock, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.holdPacketsMode([][]byte{{1}}, time.Millisecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			sends := 0
			err = d.transmitAdmitted(1, clock, func() error { now = now.Add(delay); return nil }, func() error { sends++; return nil })
			if err != nil || sends != 1 {
				t.Fatal(err, sends)
			}
			state, err := d.State(now)
			want := uint64(30000 + delay*100000/time.Second - min(delay, time.Millisecond)*1000000/time.Second - 100)
			if err != nil || state.TokenHundredths != want {
				t.Fatal("admission elapsed time lost from holding account", state, want, err)
			}
			if d.held != nil || d.exitHeld != h {
				t.Fatal("competing hold not yielded")
			}
			if err := e.Cancel(); err != nil {
				t.Fatal(err)
			}
			state, err = d.State(now)
			if err != nil || state.ReservedHundredths != 0 {
				t.Fatal("reservation leak", state, err)
			}
		})
	}
}

func TestSendDomainAdmissionDoesNotBackdateSpend(t *testing.T) {
	for _, mode := range []string{"success", "send-error", "denied"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(10000, now.Add(-time.Second))
			failure := errors.New("not sent or failed")
			sends := 0
			err := d.transmitAdmitted(100, func() time.Time { return now }, func() error {
				now = now.Add(time.Second)
				if mode == "denied" {
					return failure
				}
				return nil
			}, func() error {
				sends++
				if mode == "send-error" {
					return failure
				}
				return nil
			})
			if (err == nil) != (mode == "success") {
				t.Fatal(err)
			}
			want, wantSends := uint64(20000), 1
			if mode == "denied" {
				want, wantSends = 30000, 0
			}
			state, stateErr := d.State(now)
			if stateErr != nil || state.TokenHundredths != want || state.ReservedHundredths != 0 || sends != wantSends {
				t.Fatal("delayed admission backdated the spend", state, stateErr, sends)
			}
		})
	}
}
