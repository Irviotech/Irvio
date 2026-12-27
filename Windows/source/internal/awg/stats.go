// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"log/slog"
	"net/netip"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// logBSEFinalStats runs once after Device workers stop and never includes peer or key material.
func (t *Transport) logBSEFinalStats() {
	if t == nil || t.config.BSE == nil {
		return
	}
	logger := t.config.BSEStatsLogger
	if logger == nil {
		logger = slog.Default()
	}
	stats := t.BSEStats()
	logger.Info("BSE_TRANSPORT_FINAL", "controlled_scheduler", t.config.BSE.ControlledScheduler,
		"budget_domain_id", t.config.BSE.Domain.DiagnosticID(),
		"direction", "outbound", "accounting_model", "STACK_ESTIMATE",
		"scheduled_batches", stats.ScheduledBatches, "completed_schedules", stats.CompletedSchedules,
		"staged_original_ips", stats.StagedOriginalIPs, "scheduled_original_ips", stats.ScheduledOriginalIPs,
		"failed_schedules", stats.FailedSchedules,
		"budget_rejected_useful", stats.BudgetRejectedUsefulDatagrams,
		"budget_rejected_service", stats.BudgetRejectedServiceDatagrams,
		"feature_unconfirmed_packets", stats.FeatureUnconfirmedPackets,
		"last_feature_failure", stats.LastFeatureFailure,
		"last_accepted_caps", stats.LastAcceptedCaps,
		"last_episode_admission", stats.LastEpisodeAdmission,
		"local_caps_tx", stats.LocalCapsTX,
		"peer_caps_not_received_packets", stats.PeerCapsNotReceivedPackets,
		"feature_not_advertised_packets", stats.FeatureNotAdvertisedPackets,
		"feature_params_unusable_packets", stats.FeatureParamsUnusablePackets,
		"receive", stats.Receive,
		"reassembly", stats.Reassembly,
		"submit_stack_estimate", stats.Submit,
		"submit_awg_stack_estimate", stats.SubmitAWG,
		"submit_bse_stack_estimate", stats.SubmitBSE,
		"schedule_budget_failures", stats.ScheduleBudgetFailures,
		"schedule_reservation_failures", stats.ScheduleReservationFailures,
		"schedule_rejected_failures", stats.ScheduleRejectedFailures,
		"schedule_deadline_failures", stats.ScheduleDeadlineFailures,
		"expired_cover_tails", stats.ExpiredCoverTails,
		"readiness_cancelled_schedules", stats.ReadinessCancelledSchedules,
		"readiness_loss", stats.ReadinessLoss,
		"send_ceiling_rejected_batches", stats.SendCeilingRejectedBatches,
		"policy_congestion_cancellations", stats.PolicyCongestionCancellations,
		"idle_preemption_cancellations", stats.IdlePreemptionCancellations,
		"schedule_other_failures", stats.ScheduleOtherFailures)
	if domain := t.config.BSE.Domain; domain != nil {
		if domain.TrafficFunded() {
			state := domain.TrafficState()
			logger.Info("BSE_TRAFFIC_BUDGET_FINAL", "scope", "egress_domain_cumulative", "cost_model", "TRAFFIC-FUNDED-1",
				"profile_revision", "adaptive-traffic-v1", "profile", state.Profile, "calibrated", state.Calibrated,
				"calibration_seconds", state.CalibrationSeconds, "observed_useful_bytes_per_second", state.ObservedUsefulBytesPerSecond,
				"optional_limit_bytes_per_second", state.OptionalLimitBytesPerSecond,
				"useful_bytes", state.UsefulBytes, "optional_attempted_bytes", state.OptionalAttemptedBytes,
				"mandatory_overhead_bytes", state.MandatoryOverheadBytes, "credit_hundredths", state.CreditHundredths)
			return
		}
		holding := domain.HoldingStats()
		observation := domain.Observation()
		accounting := observation.Accounting
		logger.Info("BSE_DOMAIN_SNAPSHOT", "scope", "egress_domain_cumulative",
			"egress_domain", "configured_process_shared_send_resource",
			"capacity_source", "configured",
			"holding_model", "funded_union_until_submit_or_withdrawal",
			"budget_domain_id", domain.DiagnosticID(), "direction", "outbound",
			"accounting_model", "STACK_ESTIMATE",
			"scheduled_slot_admission_timing", domain.SlotTiming(),
			"capacity_bytes_per_second", observation.State.CapacityBytesPerSecond,
			"token_hundredths", observation.State.TokenHundredths,
			"reserved_hundredths", observation.State.ReservedHundredths,
			"capacity_epoch", observation.State.Epoch,
			"holding_at_accounting_time", observation.HoldingAtAccountingTime,
			"holding_remaining_at_accounting_time_ns", observation.HoldingRemainingNanoseconds,
			"transferred_packets", holding.TransferredPackets, "dropped_packets", holding.DroppedPackets,
			"holding_queue_age_samples", holding.QueueAgeSamples, "holding_queue_age_ns", holding.QueueAgeNanoseconds,
			"holding_queue_age_max_ns", holding.QueueAgeMaxNanoseconds, "holding_queue_age_unavailable", holding.QueueAgeUnavailable,
			"holding_queue_age_overflow", holding.QueueAgeOverflow,
			"dropped_before_send_packets", holding.DroppedBeforeSendPackets,
			"watchdog_dropped_packets", holding.WatchdogDroppedPackets,
			"expired_batches", holding.ExpiredBatches, "ready_for_exit_packets", holding.ReadyForExitPackets,
			"spent_hundredths", accounting.SpentHundredths, "holding_hundredths", accounting.HoldingHundredths,
			"accounting_overflow", accounting.Overflow, "domain_faulted", accounting.Faulted)
	}
}

// BSEStats exposes local counters only, without payload, peer identifiers or key material.
func (t *Transport) BSEStats() device.BSEStats {
	if t == nil || t.device == nil {
		return device.BSEStats{}
	}
	return t.device.BSEStats()
}

// BindStats is a race-safe bounded counter snapshot.
type BindStats struct {
	OpenCalls       uint64
	CloseCalls      uint64
	SendPackets     uint64
	SendBytes       uint64
	ReceivePackets  uint64
	ReceiveBytes    uint64
	SendIPv4        uint64
	SendIPv6        uint64
	ReceiveIPv4     uint64
	ReceiveIPv6     uint64
	ReceiveTooLarge uint64
	LastSend        netip.AddrPort
	LastReceive     netip.AddrPort
}

type bindCounters struct {
	openCalls, closeCalls        atomic.Uint64
	sendPackets, sendBytes       atomic.Uint64
	receivePackets, receiveBytes atomic.Uint64
	sendIPv4, sendIPv6           atomic.Uint64
	receiveIPv4, receiveIPv6     atomic.Uint64
	receiveTooLarge              atomic.Uint64
	lastSend, lastReceive        atomic.Value
}

func (c *bindCounters) snapshot() BindStats {
	return BindStats{
		OpenCalls: c.openCalls.Load(), CloseCalls: c.closeCalls.Load(),
		SendPackets: c.sendPackets.Load(), SendBytes: c.sendBytes.Load(),
		ReceivePackets: c.receivePackets.Load(), ReceiveBytes: c.receiveBytes.Load(),
		SendIPv4: c.sendIPv4.Load(), SendIPv6: c.sendIPv6.Load(),
		ReceiveIPv4: c.receiveIPv4.Load(), ReceiveIPv6: c.receiveIPv6.Load(),
		ReceiveTooLarge: c.receiveTooLarge.Load(),
		LastSend:        loadAddrPort(&c.lastSend),
		LastReceive:     loadAddrPort(&c.lastReceive),
	}
}

func loadAddrPort(value *atomic.Value) netip.AddrPort {
	loaded := value.Load()
	if loaded == nil {
		return netip.AddrPort{}
	}
	return loaded.(netip.AddrPort)
}
