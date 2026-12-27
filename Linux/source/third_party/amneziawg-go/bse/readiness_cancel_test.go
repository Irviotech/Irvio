// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"testing"
	"time"
)

func TestReadinessCancellationDropsHeldPlaintext(t *testing.T) {
	for _, reason := range []string{"key", "path", "reconcile-key", "reconcile-path", "reconcile-both", "congestion", "ordinary"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Unix(100, 0)
			c, err := newModeControllerClock(ModePolicy{ActivityWindow: 10 * time.Millisecond, BulkQueueBytes: 1024}, func() (time.Time, error) { return now, nil })
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range []ActivityEvent{PathConfirmed, KeyReady, UsefulTx} {
				if err := c.Observe(event, now); err != nil {
					t.Fatal(err)
				}
			}
			d, _ := NewSendDomain(1000, now.Add(-time.Second))
			e, err := d.admitEpisode(admissionEpisode(), 250*time.Microsecond, 3, func() time.Time { return now }, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = e.holdPacketsMode([][]byte{{1}, {2}, {3}}, 250*time.Microsecond, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			s, err := c.State(now)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Attach(e, s.Revision, now); err != nil {
				t.Fatal(err)
			}
			switch reason {
			case "key":
				err = c.Observe(KeyUnavailable, now)
			case "path":
				err = c.Observe(PathUnconfirmed, now)
			case "reconcile-key":
				err = c.ReconcileReadiness(false, true)
			case "reconcile-path":
				err = c.ReconcileReadiness(true, false)
			case "reconcile-both":
				err = c.ReconcileReadiness(false, false)
			case "congestion":
				err = c.Observe(CongestionOn, now)
			case "ordinary":
				err = e.Cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			want := reason != "congestion" && reason != "ordinary"
			wantPolicy := NoPolicyCancellation
			if reason == "congestion" {
				wantPolicy = CongestionCancellation
			}
			if e.PolicyCancellation() != wantPolicy {
				t.Fatal("wrong policy cancellation", e.PolicyCancellation())
			}
			if e.ReadinessCancelled() != want {
				t.Fatal("incorrect cancellation reason", reason)
			}
			wantLoss := ReadinessLoss{KeyUnavailable: reason == "key" || reason == "reconcile-key" || reason == "reconcile-both", PathUnconfirmed: reason == "path" || reason == "reconcile-path" || reason == "reconcile-both"}
			if got := e.ReadinessLoss(); got != wantLoss {
				t.Fatal("incorrect readiness detail", got, wantLoss)
			}
			if _, _, _, active := e.Due(); active {
				t.Fatal("cancelled grant still active")
			}
			if got := d.HoldingStats(); got.DroppedPackets != 3 || got.WatchdogDroppedPackets != 0 {
				t.Fatal(got)
			}
			state, err := d.State(now)
			if err != nil || state.ReservedHundredths != 0 || d.held != nil || d.exitHeld != nil {
				t.Fatal("holding residue", state, err)
			}
			if err := e.cancelForReadiness(); err != nil {
				t.Fatal(err)
			}
			if e.ReadinessCancelled() != want {
				t.Fatal("retroactively changed cancellation reason")
			}
			if e.ReadinessLoss() != wantLoss {
				t.Fatal("retroactively changed readiness detail")
			}
		})
	}
}

func TestReadinessCancellationDoesNotHidePriorExpiry(t *testing.T) {
	for _, drain := range []bool{false, true} {
		now := time.Unix(100, 0)
		d, _ := NewSendDomain(1000, now.Add(-time.Second))
		e, err := d.admitEpisode(admissionEpisode(), 0, 0, func() time.Time { return now }, nil)
		if err != nil {
			t.Fatal(err)
		}
		d.mu.Lock()
		e.scheduleExpired, e.drainRequested = !drain, drain
		d.mu.Unlock()
		if err := e.cancelForReadiness(); err != nil {
			t.Fatal(err)
		}
		if e.ReadinessCancelled() {
			t.Fatal("readiness loss masked earlier expiry/drain")
		}
		if e.ReadinessLoss() != (ReadinessLoss{}) {
			t.Fatal("expiry/drain acquired readiness detail")
		}
	}
}

func TestPolicyCancellationIdleAndTerminal(t *testing.T) {
	for _, trigger := range []string{"queue", "tx", "rx"} {
		t.Run(trigger, func(t *testing.T) {
			now := time.Unix(100, 0)
			d, _ := NewSendDomain(100000, now.Add(-time.Second))
			if err := d.ConfigureIdle(1000, now); err != nil {
				t.Fatal(err)
			}
			now = now.Add(100 * time.Millisecond)
			e, err := d.admitEpisode(idleEpisode(1000), 0, 0, func() time.Time { return now }, nil)
			if err != nil {
				t.Fatal(err)
			}
			c, _ := NewModeController(ModePolicy{ActivityWindow: time.Millisecond, BulkQueueBytes: 1024, AllowIdle: true})
			c.Observe(PathConfirmed, now)
			c.Observe(KeyReady, now)
			s, _ := c.State(now)
			if err := c.Attach(e, s.Revision, now); err != nil {
				t.Fatal(err)
			}
			switch trigger {
			case "queue":
				err = c.SetQueue(1, now)
			case "tx":
				err = c.Observe(UsefulTx, now)
			case "rx":
				err = c.Observe(UsefulRx, now)
			}
			if err != nil || e.PolicyCancellation() != IdlePreemptionCancellation || e.ReadinessCancelled() {
				t.Fatal(err, e.PolicyCancellation())
			}
			before, _ := d.State(now)
			if before.ReservedHundredths != 0 {
				t.Fatal(before)
			}
			if err := e.cancelForPolicy(CongestionCancellation); err != nil {
				t.Fatal(err)
			}
			after, _ := d.State(now)
			if e.PolicyCancellation() != IdlePreemptionCancellation || before != after {
				t.Fatal("terminal reason or ledger changed")
			}
		})
	}
	for _, drain := range []bool{false, true} {
		now := time.Unix(100, 0)
		d, _ := NewSendDomain(1000, now.Add(-time.Second))
		e, err := d.admitEpisode(admissionEpisode(), 0, 0, func() time.Time { return now }, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.scheduleExpired, e.drainRequested = !drain, drain
		if err := e.cancelForPolicy(CongestionCancellation); err != nil {
			t.Fatal(err)
		}
		if e.PolicyCancellation() != NoPolicyCancellation {
			t.Fatal("prior expiry/drain relabeled")
		}
	}
}
