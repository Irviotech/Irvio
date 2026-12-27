// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package runtime

import (
	"bytes"
	"encoding/json"
	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"log/slog"
	"testing"
)

func TestBSETrafficDiagnostics(t *testing.T) {
	d, err := bse.NewTrafficFundedSendDomain()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	logBSEImplementation(slog.New(slog.NewJSONHandler(&output, nil)), &ProductionConfig{BSE: &awg.BSEConfig{Domain: d}})
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["cost_model"] != "TRAFFIC-FUNDED-1" || record["rfc_revision"] != "0.2.3-draft" || record["vcs_revision"] == "0.2.3-draft" {
		t.Fatal(record)
	}
}
