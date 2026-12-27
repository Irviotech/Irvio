// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEFinalDiagnosticFields(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	transport := &Transport{config: Config{BSEStatsLogger: logger}}
	transport.logBSEFinalStats()
	if output.Len() != 0 {
		t.Fatal("legacy transport emitted BSE diagnostics")
	}
	transport.config.BSE = &BSEConfig{ControlledScheduler: true}
	transport.logBSEFinalStats()
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["msg"] != "BSE_TRANSPORT_FINAL" || record["controlled_scheduler"] != true {
		t.Fatal("missing final scheduler record", record)
	}
	allowed := map[string]bool{"time": true, "level": true, "msg": true, "controlled_scheduler": true,
		"send_ceiling_rejected_batches":   true,
		"policy_congestion_cancellations": true, "idle_preemption_cancellations": true,
		"staged_original_ips": true, "scheduled_original_ips": true,
		"last_feature_failure":   true,
		"last_episode_admission": true,
		"last_accepted_caps":     true, "reassembly": true,
		"local_caps_tx":    true,
		"readiness_loss":   true,
		"budget_domain_id": true, "direction": true, "accounting_model": true,
		"peer_caps_not_received_packets": true, "feature_not_advertised_packets": true,
		"feature_params_unusable_packets": true, "receive": true, "submit_stack_estimate": true,
		"submit_awg_stack_estimate": true, "submit_bse_stack_estimate": true,
		"scheduled_batches": true, "completed_schedules": true, "failed_schedules": true,
		"budget_rejected_useful": true, "budget_rejected_service": true, "feature_unconfirmed_packets": true,
		"schedule_budget_failures": true, "schedule_reservation_failures": true, "schedule_rejected_failures": true,
		"schedule_deadline_failures": true, "schedule_other_failures": true, "expired_cover_tails": true,
		"readiness_cancelled_schedules": true}
	for name := range record {
		if !allowed[name] {
			t.Fatal("unexpected diagnostic field", name)
		}
	}
	if len(record) != len(allowed) {
		t.Fatal("missing counters", record)
	}
	receive, ok := record["receive"].(map[string]any)
	if !ok || len(receive) != 19 {
		t.Fatal("receive diagnostics missing or changed", record["receive"])
	}
	for name, value := range receive {
		if value != float64(0) {
			t.Fatal("unexpected nonnumeric or nonzero empty receive counter", name, value)
		}
	}
}

func TestBSEDomainDiagnosticIsCumulativeAndReadOnly(t *testing.T) {
	var output bytes.Buffer
	domain, err := bse.NewSendDomain(1000, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before := domain.Accounting()
	holding := domain.HoldingStats()
	transport := &Transport{config: Config{BSEStatsLogger: slog.New(slog.NewJSONHandler(&output, nil)), BSE: &BSEConfig{Domain: domain}}}
	transport.logBSEFinalStats()
	decoder := json.NewDecoder(&output)
	var final, snapshot map[string]any
	if err := decoder.Decode(&final); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	if final["msg"] != "BSE_TRANSPORT_FINAL" || snapshot["msg"] != "BSE_DOMAIN_SNAPSHOT" || snapshot["scope"] != "egress_domain_cumulative" {
		t.Fatal("incorrect diagnostic scope", final, snapshot)
	}
	allowed := map[string]bool{"time": true, "level": true, "msg": true, "scope": true,
		"scheduled_slot_admission_timing": true,
		"egress_domain":                   true, "capacity_source": true, "holding_model": true,
		"holding_queue_age_samples": true, "holding_queue_age_ns": true, "holding_queue_age_max_ns": true,
		"holding_queue_age_unavailable": true, "holding_queue_age_overflow": true,
		"holding_at_accounting_time": true, "holding_remaining_at_accounting_time_ns": true,
		"budget_domain_id": true, "direction": true, "accounting_model": true,
		"capacity_bytes_per_second": true, "token_hundredths": true, "reserved_hundredths": true, "capacity_epoch": true,
		"transferred_packets": true, "dropped_packets": true, "dropped_before_send_packets": true,
		"watchdog_dropped_packets": true, "expired_batches": true, "ready_for_exit_packets": true,
		"spent_hundredths": true, "holding_hundredths": true, "accounting_overflow": true, "domain_faulted": true}
	for name := range snapshot {
		if !allowed[name] {
			t.Fatal("unexpected domain field", name)
		}
	}
	if len(snapshot) != len(allowed) || domain.Accounting() != before || domain.HoldingStats() != holding {
		t.Fatal("missing field or observation changed state")
	}
	if snapshot["budget_domain_id"] != float64(domain.DiagnosticID()) || final["budget_domain_id"] != snapshot["budget_domain_id"] || snapshot["direction"] != "outbound" || snapshot["accounting_model"] != "STACK_ESTIMATE" {
		t.Fatal("missing domain attribution", final, snapshot)
	}
	if snapshot["capacity_bytes_per_second"] != float64(1000) || snapshot["token_hundredths"] != float64(0) || snapshot["reserved_hundredths"] != float64(0) || snapshot["capacity_epoch"] != float64(1) {
		t.Fatal("incorrect read-only ledger state", snapshot)
	}
	if snapshot["egress_domain"] != "configured_process_shared_send_resource" || snapshot["capacity_source"] != "configured" || snapshot["holding_model"] != "funded_union_until_submit_or_withdrawal" {
		t.Fatal("missing configured-resource boundaries", snapshot)
	}
	domain.FailClosed(errors.New("sensitive injected failure"))
	before = domain.Accounting()
	output.Reset()
	transport.logBSEFinalStats()
	if bytes.Contains(output.Bytes(), []byte("sensitive")) {
		t.Fatal("domain diagnostic exposed its failure detail")
	}
	decoder = json.NewDecoder(&output)
	if err := decoder.Decode(&final); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot["domain_faulted"] != true || domain.Accounting() != before {
		t.Fatal("fault hidden or diagnostic reset accounting", snapshot)
	}
}
