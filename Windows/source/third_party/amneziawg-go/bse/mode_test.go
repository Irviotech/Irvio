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

func TestModeUsefulEventsAndGates(t *testing.T) {
	now := time.Unix(100, 0)
	c, err := NewModeController(ModePolicy{ActivityWindow: 10 * time.Millisecond, BulkQueueBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []ActivityEvent{PathConfirmed, KeyReady, UsefulRx} {
		if err := c.Observe(event, now); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := c.State(now)
	if s.Mode != Active || !s.CanStart {
		t.Fatal(s)
	}
	rev := s.Revision
	now = now.Add(9 * time.Millisecond)
	for _, event := range []ActivityEvent{DummyRx, DummyTx, ControlRx, ControlTx, ExtensionRx, ExtensionTx} {
		if err := c.Observe(event, now); err != nil {
			t.Fatal(err)
		}
	}
	s, _ = c.State(now.Add(time.Millisecond))
	if s.Mode != Idle || s.CanStart || s.Revision != rev {
		t.Fatal("non-data extended activity", s)
	}
	now = now.Add(time.Millisecond)
	if err := c.SetQueue(1024, now); err != nil {
		t.Fatal(err)
	}
	s, _ = c.State(now)
	if s.Mode != Bulk || !s.CanStart {
		t.Fatal(s)
	}
	if err := c.Observe(CongestionOn, now); err != nil {
		t.Fatal(err)
	}
	s, _ = c.State(now)
	if s.CanStart {
		t.Fatal("cover during congestion")
	}
	if err := c.Observe(UsefulTx, now.Add(-time.Second)); err == nil {
		t.Fatal("backward event")
	}
}

func TestModeGapAndRevocation(t *testing.T) {
	for _, event := range []ActivityEvent{PathUnconfirmed, KeyUnavailable, CongestionOn} {
		t.Run(string(rune('a'+event)), func(t *testing.T) {
			now := time.Unix(100, 0)
			c, _ := NewModeController(ModePolicy{ActivityWindow: 10 * time.Millisecond, BulkQueueBytes: 1024})
			c.Observe(PathConfirmed, now)
			c.Observe(KeyReady, now)
			c.SetQueue(100, now)
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			grant, err := d.admitEpisode(admissionEpisode(), 0, 0, func() time.Time { return now }, nil)
			if err != nil {
				t.Fatal(err)
			}
			s, _ := c.State(now)
			if err := c.Attach(grant, s.Revision, now); err != nil {
				t.Fatal(err)
			}
			_, _, due, _ := grant.Due()
			c.SetQueue(0, now)
			c.Observe(DummyRx, now)
			s, _ = c.State(now)
			if s.Mode != Gap || s.CanStart || !s.EpisodeActive {
				t.Fatal(s)
			}
			_, _, after, _ := grant.Due()
			if !after.Equal(due) {
				t.Fatal("Gap shifted episode")
			}
			if err := c.Observe(event, now); err != nil {
				t.Fatal(err)
			}
			if _, _, _, active := grant.Due(); active {
				t.Fatal("unsafe grant retained")
			}
			state, _ := d.State(now)
			if state.ReservedHundredths != 0 || state.TokenHundredths != 3000 {
				t.Fatal(state)
			}
		})
	}
}

func TestModeStaleProposalCancelled(t *testing.T) {
	now := time.Unix(100, 0)
	c, _ := NewModeController(ModePolicy{ActivityWindow: time.Millisecond, BulkQueueBytes: 1024})
	c.Observe(PathConfirmed, now)
	c.Observe(KeyReady, now)
	c.SetQueue(10, now)
	s, _ := c.State(now)
	d, _ := NewSendDomain(1000, now.Add(-time.Second))
	grant, err := d.admitEpisode(admissionEpisode(), 0, 0, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.SetQueue(2048, now)
	if c.Attach(grant, s.Revision, now) == nil {
		t.Fatal("stale Active proposal entered Bulk")
	}
	if _, _, _, active := grant.Due(); active {
		t.Fatal("stale reserve leaked")
	}
}

func TestModeConcurrentAttachAndPathLoss(t *testing.T) {
	for i := 0; i < 100; i++ {
		now := time.Unix(100, 0)
		c, _ := NewModeController(ModePolicy{ActivityWindow: time.Millisecond, BulkQueueBytes: 1024})
		c.Observe(PathConfirmed, now)
		c.Observe(KeyReady, now)
		c.SetQueue(10, now)
		s, _ := c.State(now)
		d, _ := NewSendDomain(1000, now.Add(-time.Second))
		grant, err := d.admitEpisode(admissionEpisode(), 0, 0, func() time.Time { return now }, nil)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = c.Attach(grant, s.Revision, now) }()
		go func() {
			defer wg.Done()
			if err := c.Observe(PathUnconfirmed, now); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		s, _ = c.State(now)
		if s.CanStart || s.EpisodeActive {
			t.Fatal("cover survived path loss", s)
		}
		if _, _, _, active := grant.Due(); active {
			t.Fatal("grant survived path loss")
		}
		state, _ := d.State(now)
		if state.ReservedHundredths != 0 {
			t.Fatal("reservation leaked", state)
		}
	}
}
