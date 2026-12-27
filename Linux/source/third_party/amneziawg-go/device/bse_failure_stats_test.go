// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEScheduleFailureCounters(t *testing.T) {
	d := &Device{}
	d.bseStats.recordScheduleFailure(nil)
	if d.BSEStats().FailedSchedules != 0 {
		t.Fatal("nil classified as failure")
	}
	causes := []error{context.DeadlineExceeded, bse.ErrHoldDeadline, bse.ErrBudget, bse.ErrBudgetTime,
		bse.ErrReservation, bse.ErrSchedule, errors.New("bind failure"), bse.ErrCoverTailExpired}
	var wg sync.WaitGroup
	for _, cause := range causes {
		wg.Add(1)
		go func(cause error) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				d.bseStats.recordScheduleFailure(fmt.Errorf("worker: %w", cause))
			}
		}(cause)
	}
	wg.Wait()
	s := d.BSEStats()
	if s.FailedSchedules != 700 || s.ScheduleBudgetFailures != 200 || s.ScheduleDeadlineFailures != 200 ||
		s.ScheduleReservationFailures != 100 || s.ScheduleRejectedFailures != 100 || s.ScheduleOtherFailures != 100 {
		t.Fatal("incorrect classified totals", s)
	}
	if s.ExpiredCoverTails != 100 || s.CompletedSchedules != 0 || s.ScheduledBatches != 0 || s.BudgetRejectedUsefulDatagrams != 0 {
		t.Fatal("classification changed unrelated counters", s)
	}
}

func TestBSEPolicyCancellationCounters(t *testing.T) {
	d := &Device{}
	d.bseStats.recordPolicyCancellation(bse.NoPolicyCancellation)
	d.bseStats.recordPolicyCancellation(bse.CongestionCancellation)
	d.bseStats.recordPolicyCancellation(bse.IdlePreemptionCancellation)
	d.bseStats.recordScheduleFailure(errors.New("bind failure"))
	s := d.BSEStats()
	if s.PolicyCongestionCancellations != 1 || s.IdlePreemptionCancellations != 1 || s.FailedSchedules != 1 || s.ScheduleOtherFailures != 1 {
		t.Fatal(s)
	}
}

func TestBSEReadinessCancellationClassification(t *testing.T) {
	d := &Device{}
	for _, cause := range []error{bse.ErrReservation, bse.ErrHoldDeadline} {
		d.bseStats.recordScheduleOutcome(fmt.Errorf("worker: %w", cause), true)
	}
	for _, cause := range []error{bse.ErrHoldDeadline, bse.ErrReservation, bse.ErrBudget, errors.New("bind failure")} {
		d.bseStats.recordScheduleOutcome(cause, cause != bse.ErrHoldDeadline && cause != bse.ErrReservation)
	}
	s := d.BSEStats()
	if s.ReadinessCancelledSchedules != 2 || s.FailedSchedules != 4 || s.ScheduleDeadlineFailures != 1 || s.ScheduleReservationFailures != 1 || s.ScheduleBudgetFailures != 1 || s.ScheduleOtherFailures != 1 {
		t.Fatal("cancellation hid a real failure or became a deadline", s)
	}
}

func TestBSEReadinessLossDetail(t *testing.T) {
	d := &Device{}
	both := bse.ReadinessLoss{KeyUnavailable: true, PathUnconfirmed: true}
	d.bseStats.recordScheduleOutcome(bse.ErrReservation, true, both)
	d.bseStats.recordScheduleOutcome(bse.ErrHoldDeadline, true, bse.ReadinessLoss{PathUnconfirmed: true})
	d.bseStats.recordScheduleOutcome(bse.ErrBudget, true, both)
	d.bseStats.recordScheduleOutcome(bse.ErrReservation, false, both)
	got := d.BSEStats()
	if got.ReadinessLoss != (BSEReadinessLossStats{KeyUnavailable: 1, PathUnconfirmed: 2}) || got.ReadinessCancelledSchedules != 2 || got.FailedSchedules != 2 {
		t.Fatal(got)
	}
}
