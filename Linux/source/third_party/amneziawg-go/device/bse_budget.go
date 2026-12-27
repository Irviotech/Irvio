// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"errors"
	"math/bits"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// BSEStats counts admission failures, including service attempts later retried.
type BSEStats struct {
	PolicyCongestionCancellations, IdlePreemptionCancellations uint64
	SendCeilingRejectedBatches                                 uint64
	LastEpisodeAdmission                                       BSEEpisodeAdmission
	ReadinessLoss                                              BSEReadinessLossStats
	StagedOriginalIPs, ScheduledOriginalIPs                    uint64
	Reassembly                                                 bse.ReassemblyStats
	LastAcceptedCaps                                           BSEAcceptedCaps
	LocalCapsTX                                                BSECapsTXStats
	LastFeatureFailure                                         BSEFeatureFailure
	Submit                                                     BSESubmitStats
	SubmitAWG, SubmitBSE                                       BSESubmitStats
	Receive                                                    BSEReceiveStats
	BudgetRejectedUsefulDatagrams                              uint64
	BudgetRejectedServiceDatagrams                             uint64
	ScheduledBatches                                           uint64
	CompletedSchedules                                         uint64
	FailedSchedules                                            uint64
	FeatureUnconfirmedPackets                                  uint64
	PeerCapsNotReceivedPackets                                 uint64
	FeatureNotAdvertisedPackets                                uint64
	FeatureParamsUnusablePackets                               uint64
	ScheduleBudgetFailures                                     uint64
	ScheduleReservationFailures                                uint64
	ScheduleRejectedFailures                                   uint64
	ScheduleDeadlineFailures                                   uint64
	ScheduleOtherFailures                                      uint64
	ExpiredCoverTails                                          uint64
	ReadinessCancelledSchedules                                uint64
}

type bseSendCounters struct {
	policyCongestion, idlePreemption        atomic.Uint64
	sendCeilingRejected                     atomic.Uint64
	lastEpisodeAdmission                    atomic.Pointer[BSEEpisodeAdmission]
	readinessKey, readinessPath             atomic.Uint64
	stagedOriginalIPs, scheduledOriginalIPs atomic.Uint64
	lastAcceptedCaps                        atomic.Pointer[BSEAcceptedCaps]
	localCapsTX                             bseCapsTXCounters
	lastFeatureFailure                      atomic.Pointer[BSEFeatureFailure]
	submit                                  bseSubmitCounters
	submitAWG, submitBSE                    bseSubmitCounters
	receive                                 bseReceiveCounters
	usefulRejected                          atomic.Uint64
	serviceRejected                         atomic.Uint64
	scheduled                               atomic.Uint64
	completed                               atomic.Uint64
	failed                                  atomic.Uint64
	featureUnconfirmed                      atomic.Uint64
	peerCapsNotReceived                     atomic.Uint64
	featureNotAdvertised                    atomic.Uint64
	featureParamsUnusable                   atomic.Uint64
	budgetFailures                          atomic.Uint64
	reservationFailures                     atomic.Uint64
	rejectedFailures                        atomic.Uint64
	deadlineFailures                        atomic.Uint64
	otherFailures                           atomic.Uint64
	expiredCoverTails                       atomic.Uint64
	readinessCancelled                      atomic.Uint64
}

// recordPolicyCancellation observes the worker's completed grant without reclassifying errors.
func (c *bseSendCounters) recordPolicyCancellation(reason bse.PolicyCancellation) {
	switch reason {
	case bse.CongestionCancellation:
		c.policyCongestion.Add(1)
	case bse.IdlePreemptionCancellation:
		c.idlePreemption.Add(1)
	}
}

// recordScheduleOutcome preserves real budget/send errors even when readiness was later withdrawn.
func (c *bseSendCounters) recordScheduleOutcome(err error, readinessLost bool, detail ...bse.ReadinessLoss) {
	if readinessLost && (errors.Is(err, bse.ErrReservation) || errors.Is(err, bse.ErrHoldDeadline)) {
		c.readinessCancelled.Add(1)
		if len(detail) > 0 {
			if detail[0].KeyUnavailable {
				c.readinessKey.Add(1)
			}
			if detail[0].PathUnconfirmed {
				c.readinessPath.Add(1)
			}
		}
		return
	}
	c.recordScheduleFailure(err)
}

// BSEReadinessLossStats counts overlapping readiness conditions, not exclusive causes.
type BSEReadinessLossStats struct {
	KeyUnavailable, PathUnconfirmed uint64
}

// recordScheduleFailure classifies once without retaining errors, peers or packet data.
func (c *bseSendCounters) recordScheduleFailure(err error) {
	if err == nil {
		return
	}
	if errors.Is(err, bse.ErrCoverTailExpired) {
		c.expiredCoverTails.Add(1)
		return
	}
	c.failed.Add(1)
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, bse.ErrHoldDeadline):
		c.deadlineFailures.Add(1)
	case errors.Is(err, bse.ErrBudget), errors.Is(err, bse.ErrBudgetTime):
		c.budgetFailures.Add(1)
	case errors.Is(err, bse.ErrReservation):
		c.reservationFailures.Add(1)
	case errors.Is(err, bse.ErrSchedule):
		c.rejectedFailures.Add(1)
	default:
		c.otherFailures.Add(1)
	}
}

func (device *Device) BSEStats() BSEStats {
	c := &device.bseStats
	device.bseReceiveMu.Lock()
	receiver := device.bseReceiver
	device.bseReceiveMu.Unlock()
	var assembly bse.ReassemblyStats
	if receiver != nil {
		assembly = receiver.reassembly.Stats()
	}
	return BSEStats{StagedOriginalIPs: c.stagedOriginalIPs.Load(), ScheduledOriginalIPs: c.scheduledOriginalIPs.Load(), Reassembly: assembly, LastAcceptedCaps: c.acceptedCapsSnapshot(), LocalCapsTX: c.localCapsTX.snapshot(), LastFeatureFailure: c.featureFailureSnapshot(), Submit: c.submit.snapshot(), Receive: c.receive.snapshot(), BudgetRejectedUsefulDatagrams: c.usefulRejected.Load(), BudgetRejectedServiceDatagrams: c.serviceRejected.Load(),
		SendCeilingRejectedBatches: c.sendCeilingRejected.Load(),
		SubmitAWG:                  c.submitAWG.snapshot(), SubmitBSE: c.submitBSE.snapshot(),
		PolicyCongestionCancellations: c.policyCongestion.Load(), IdlePreemptionCancellations: c.idlePreemption.Load(),
		LastEpisodeAdmission: c.episodeAdmissionSnapshot(),
		ReadinessLoss:        BSEReadinessLossStats{KeyUnavailable: c.readinessKey.Load(), PathUnconfirmed: c.readinessPath.Load()},
		ScheduledBatches:     c.scheduled.Load(), CompletedSchedules: c.completed.Load(), FailedSchedules: c.failed.Load(),
		FeatureUnconfirmedPackets: c.featureUnconfirmed.Load(), ScheduleBudgetFailures: c.budgetFailures.Load(),
		PeerCapsNotReceivedPackets: c.peerCapsNotReceived.Load(), FeatureNotAdvertisedPackets: c.featureNotAdvertised.Load(),
		FeatureParamsUnusablePackets: c.featureParamsUnusable.Load(),
		ScheduleReservationFailures:  c.reservationFailures.Load(), ScheduleRejectedFailures: c.rejectedFailures.Load(),
		ScheduleDeadlineFailures: c.deadlineFailures.Load(), ScheduleOtherFailures: c.otherFailures.Load(),
		ExpiredCoverTails: c.expiredCoverTails.Load(), ReadinessCancelledSchedules: c.readinessCancelled.Load()}
}

// sendBudgeted is called with net.RLock; credits belong to this one prepared submit.
func (device *Device) sendBudgeted(buffers [][]byte, endpoint conn.Endpoint, credits []uint64) error {
	return device.sendBudgetedAdmitted(buffers, endpoint, credits, nil)
}

func (device *Device) sendBudgetedAdmitted(buffers [][]byte, endpoint conn.Endpoint, credits []uint64, admit func() error) error {
	return device.sendBudgetedAdmittedWithSend(buffers, endpoint, credits, admit, func() error { return device.sendObservedAWG(buffers, endpoint, credits) })
}

func (device *Device) sendBudgetedAdmittedWithSend(buffers [][]byte, endpoint conn.Endpoint, credits []uint64, admit, send func() error, traffic ...bool) error {
	if err := device.checkBSESendCeiling(device.bseSendCeiling.Load(), buffers, endpoint); err != nil {
		return err
	}
	domain := device.bseSendDomain.Load()
	if domain == nil {
		if admit != nil {
			if err := admit(); err != nil {
				return err
			}
		}
		return send()
	}
	if endpoint == nil || !endpoint.DstIP().IsValid() || len(credits) != 0 && len(credits) != len(buffers) {
		return bse.ErrBudget
	}
	header := uint64(28)
	if endpoint.DstIP().Is6() {
		header = 48
	}
	if domain.TrafficFunded() {
		var useful, outer uint64
		for i, buf := range buffers {
			var carry uint64
			outer, carry = bits.Add64(outer, uint64(len(buf))+header, 0)
			if carry != 0 {
				return bse.ErrBudget
			}
			if len(traffic) > 0 && traffic[0] && len(credits) > 0 {
				useful, carry = bits.Add64(useful, credits[i], 0)
				if carry != 0 {
					return bse.ErrBudget
				}
			}
		}
		optional := len(traffic) > 1 && traffic[1]
		return domain.TransmitTraffic(useful, outer, optional, admit, send)
	}
	var cost uint64
	for i, buf := range buffers {
		credit := uint64(0)
		if len(credits) != 0 {
			credit = credits[i]
		}
		extra := bse.DefenseCost(uint64(len(buf))+header, credit)
		var carry uint64
		cost, carry = bits.Add64(cost, extra, 0)
		if carry != 0 {
			return bse.ErrBudget
		}
	}
	admitted := false
	err := domain.TransmitAdmitted(cost, func() error {
		admitted = true
		if admit != nil {
			return admit()
		}
		return nil
	}, send)
	if !admitted && errors.Is(err, bse.ErrBudget) {
		for i := range buffers {
			if len(credits) != 0 && credits[i] > 0 {
				device.bseStats.usefulRejected.Add(1)
			} else {
				device.bseStats.serviceRejected.Add(1)
			}
		}
	}
	return err
}

// checkBSESendCeiling validates the whole batch before admission or socket effects.
func (device *Device) checkBSESendCeiling(ceiling int64, buffers [][]byte, endpoint conn.Endpoint) error {
	if ceiling == 0 {
		return nil
	}
	if endpoint == nil || !endpoint.DstIP().IsValid() {
		return bse.ErrPacketization
	}
	header := int64(28)
	if endpoint.DstIP().Is6() {
		header = 48
	}
	for _, buffer := range buffers {
		if int64(len(buffer))+header > ceiling {
			device.bseStats.sendCeilingRejected.Add(1)
			return bse.ErrPacketization
		}
	}
	return nil
}
