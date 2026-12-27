// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"sync"
	"testing"
	"time"
)

func idleModeFixture(t *testing.T) (*ModeController, *SendDomain, *ReservedEpisode, time.Time) {
	t.Helper()
	now := time.Unix(100, 0)
	c, err := NewModeController(ModePolicy{ActivityWindow: time.Millisecond, BulkQueueBytes: 1024, AllowIdle: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []ActivityEvent{KeyReady, PathConfirmed} {
		if err := c.Observe(event, now); err != nil {
			t.Fatal(err)
		}
	}
	d, err := NewSendDomain(100000, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ConfigureIdle(1000, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	e, err := d.admitEpisode(idleEpisode(1000), 0, 0, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Cancel() })
	return c, d, e, now
}

func TestModeIdleNonDataDoesNotCancelOrExtend(t *testing.T) {
	c, _, e, now := idleModeFixture(t)
	s, _ := c.State(now)
	if s.Mode != Idle || !s.CanStart {
		t.Fatal(s)
	}
	if err := c.Attach(e, s.Revision, now); err != nil {
		t.Fatal(err)
	}
	_, _, due, _ := e.Due()
	for _, event := range []ActivityEvent{DummyTx, DummyRx, ControlTx, ControlRx, ExtensionTx, ExtensionRx} {
		if err := c.Observe(event, now); err != nil {
			t.Fatal(err)
		}
	}
	s, _ = c.State(now)
	_, _, after, alive := e.Due()
	if s.Mode != Idle || s.CanStart || !s.EpisodeActive || !alive || !after.Equal(due) {
		t.Fatal(s, after, due)
	}
}

func TestModeIdleRevokedByUsefulAndUnsafeEvents(t *testing.T) {
	for _, event := range []ActivityEvent{UsefulTx, UsefulRx, KeyUnavailable, PathUnconfirmed, CongestionOn} {
		c, d, e, now := idleModeFixture(t)
		s, _ := c.State(now)
		if err := c.Attach(e, s.Revision, now); err != nil {
			t.Fatal(err)
		}
		if err := c.Observe(event, now); err != nil {
			t.Fatal(err)
		}
		if _, _, _, alive := e.Due(); alive {
			t.Fatal("idle grant survived", event)
		}
		main, _ := d.State(now)
		idle, _ := d.IdleState(now)
		if main.ReservedHundredths != 0 || idle.ReservedHundredths != 0 {
			t.Fatal(main, idle)
		}
		s, _ = c.State(now)
		if s.EpisodeActive {
			t.Fatal(s)
		}
		if event == UsefulTx || event == UsefulRx {
			if s.Mode != Active || !s.CanStart {
				t.Fatal(s)
			}
		} else if s.CanStart {
			t.Fatal(s)
		}
	}
}

func TestModeIdleAttachRacesReadyQueue(t *testing.T) {
	for range 100 {
		c, d, e, now := idleModeFixture(t)
		s, _ := c.State(now)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = c.Attach(e, s.Revision, now) }()
		go func() {
			defer wg.Done()
			if err := c.SetQueue(100, now); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		s, _ = c.State(now)
		if s.Mode != Active || !s.CanStart || s.EpisodeActive {
			t.Fatal(s)
		}
		if _, _, _, alive := e.Due(); alive {
			t.Fatal("idle retained after queue arrival")
		}
		main, _ := d.State(now)
		idle, _ := d.IdleState(now)
		if main.ReservedHundredths != 0 || idle.ReservedHundredths != 0 {
			t.Fatal(main, idle)
		}
	}
}
