// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package runtime

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/awg"
)

func TestBSEImplementationDiagnostics(t *testing.T) {
	for _, controlled := range []bool{false, true} {
		var output bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&output, nil))
		logBSEImplementation(logger, nil)
		logBSEImplementation(logger, &ProductionConfig{})
		if output.Len() != 0 {
			t.Fatal("legacy startup advertised BSE")
		}
		config := &ProductionConfig{BSE: &awg.BSEConfig{ControlledScheduler: controlled}}
		logBSEImplementation(nil, config)
		logBSEImplementation(logger, config)
		var record map[string]any
		if err := json.Unmarshal(output.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		wantProfile := "framing-v1"
		if controlled {
			wantProfile = "controlled-scheduler-v1"
		}
		for name, want := range map[string]any{
			"msg": "BSE_IMPLEMENTATION", "rfc_revision": "0.2.1", "wire_version": float64(2),
			"awg_upstream_version": "v3.1.20260828", "awg_upstream_commit": "b5928efb6ca19f0153958460c3d141f04abc5c2e",
			"implemented_features": "1/1:COVER_HINT_CATALOG", "profile_revision": wantProfile,
			"cost_model": "DEFENSE-COST-1", "egress_model": "STACK_ESTIMATE", "validation": "experimental",
		} {
			if record[name] != want {
				t.Fatalf("%s = %v, want %v", name, record[name], want)
			}
		}
		digest, ok := record["build_sha256"].(string)
		decoded, err := hex.DecodeString(digest)
		if !ok || err != nil || len(decoded) != 32 {
			t.Fatal("missing build identity", digest, err)
		}
		if record["vcs_revision"] == nil || record["vcs_modified"] == nil || len(record) != 15 {
			t.Fatal("unexpected diagnostic field set", record)
		}
		if config.BSE.ControlledScheduler != controlled || config.BSE.Domain != nil {
			t.Fatal("diagnostic mutated profile")
		}
	}
}
