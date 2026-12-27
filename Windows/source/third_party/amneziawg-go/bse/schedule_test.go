// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
	"time"
)

func scheduleFixture() ScheduleProfile {
	p := ModeProfile{MinSlots: 2, MaxSlots: 6, MinInterval: 100 * time.Microsecond, MaxInterval: time.Millisecond, MinOuterBytes: 128, MaxOuterBytes: 1200}
	return ScheduleProfile{Idle: p, Active: p, Bulk: p, IdleBytesPerSecond: 1000}
}

func TestScheduleBoundsAndGap(t *testing.T) {
	for _, mode := range []Mode{Idle, Active, Bulk} {
		for i := 0; i < 100; i++ {
			e, err := SampleEpisode(scheduleFixture(), mode, 100, 1400)
			if err != nil {
				t.Fatal(err)
			}
			slots := e.Slots()
			if len(slots) < 2 || len(slots) > 6 || e.MaxHold() != time.Millisecond {
				t.Fatal("profile bounds", e)
			}
			var last time.Duration
			for _, s := range slots {
				if s.After-last < 100*time.Microsecond || s.After-last > time.Millisecond || s.OuterBytes < 128 || s.OuterBytes > 1200 {
					t.Fatal(s)
				}
				last = s.After
			}
			if mode == Active {
				g, err := e.AsGap()
				if err != nil || g.Mode() != Gap || !reflect.DeepEqual(g.Slots(), slots) {
					t.Fatal("tail changed", err)
				}
				again, _ := g.AsGap()
				if !reflect.DeepEqual(again.Slots(), slots) {
					t.Fatal("gap extended episode")
				}
			} else if _, err := e.AsGap(); err == nil {
				t.Fatal("non-active tail")
			}
			slots[0].OuterBytes = 1
			if e.Slots()[0].OuterBytes == 1 {
				t.Fatal("mutable schedule escaped")
			}
		}
	}
}

func TestScheduleRejectsInvalidAndRandomFailure(t *testing.T) {
	for _, mutate := range []func(*ScheduleProfile){
		func(p *ScheduleProfile) { p.Active.MaxSlots = 65 },
		func(p *ScheduleProfile) { p.Active.MinSlots = 0 },
		func(p *ScheduleProfile) { p.Active.MaxInterval = time.Second },
		func(p *ScheduleProfile) { p.Active.MinInterval = -1 },
		func(p *ScheduleProfile) { p.Active.MaxOuterBytes = 1401 },
		func(p *ScheduleProfile) { p.Active.MinOuterBytes = 1 },
		func(p *ScheduleProfile) { p.MaxHold = 2 * time.Millisecond },
	} {
		p := scheduleFixture()
		mutate(&p)
		if _, err := SampleEpisode(p, Active, 100, 1400); !errors.Is(err, ErrSchedule) {
			t.Fatal("invalid profile", err)
		}
	}
	p := scheduleFixture()
	if _, err := SampleEpisode(p, Gap, 100, 1400); err == nil {
		t.Fatal("gap sampled fresh tail")
	}
	p.IdleBytesPerSecond = 0
	if _, err := SampleEpisode(p, Idle, 100, 1400); err == nil {
		t.Fatal("unbounded idle enabled")
	}
	if _, err := sampleEpisode(p, Active, 100, 1400, bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatal("random failure fallback", err)
	}
	if _, err := scheduleUniform(bytes.NewReader(make([]byte, 128)), 3); !errors.Is(err, ErrSchedule) {
		t.Fatal("unbounded rejection", err)
	}
}

func TestScheduleReservationCost(t *testing.T) {
	e := Episode{mode: Active, maxHold: time.Millisecond, slots: []Slot{{time.Millisecond, 100}, {2 * time.Millisecond, 200}}}
	got, err := e.ReservationCost(1001, time.Millisecond, 50)
	if err != nil || got != 352 {
		t.Fatal("Q rounded down or sends omitted", got, err)
	}
	if _, err := e.ReservationCost(1001, time.Millisecond, ^uint64(0)); err == nil {
		t.Fatal("overflow")
	}
	if _, err := e.ReservationCost(1001, 3*time.Millisecond, 0); err == nil {
		t.Fatal("holding outside episode")
	}
	d, _ := NewSendDomain(1001, time.Now())
	if err := d.Transmit(got, func() error { t.Fatal("proposal authorized unfunded send"); return nil }); err == nil {
		t.Fatal("empty budget bypassed")
	}
}
