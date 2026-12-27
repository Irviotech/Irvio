// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	goruntime "runtime"
	"runtime/debug"
	"sync"
)

// bseExecutableDigest is diagnostic only; an unavailable hash never changes network policy.
var bseExecutableDigest = sync.OnceValue(func() string {
	path, err := os.Executable()
	if err != nil {
		return "unavailable"
	}
	if goruntime.GOOS == "linux" {
		path = "/proc/self/exe"
	}
	file, err := os.Open(path)
	if err != nil {
		return "unavailable"
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(hash.Sum(nil))
})

// logBSEImplementation identifies local experimental code, not compliance or peer capabilities.
func logBSEImplementation(logger *slog.Logger, config *ProductionConfig) {
	if logger == nil || config == nil || config.BSE == nil {
		return
	}
	revision, modified := "unavailable", "unavailable"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				revision = setting.Value
			case "vcs.modified":
				modified = setting.Value
			}
		}
	}
	profile := "framing-v1"
	costModel, rfcRevision := "DEFENSE-COST-1", "0.2.1"
	if config.BSE.Domain.TrafficFunded() {
		profile, costModel, rfcRevision = "adaptive-traffic-v1", "TRAFFIC-FUNDED-1", "0.2.3-draft"
	}
	if config.BSE.ControlledScheduler {
		profile = "controlled-scheduler-v1"
	}
	logger.Info("BSE_IMPLEMENTATION",
		"build_sha256", bseExecutableDigest(), "vcs_revision", revision, "vcs_modified", modified,
		"awg_upstream_version", "v3.1.20260828", "awg_upstream_commit", "b5928efb6ca19f0153958460c3d141f04abc5c2e",
		"rfc_revision", rfcRevision, "wire_version", 2,
		"implemented_features", "1/1:COVER_HINT_CATALOG", "profile_revision", profile,
		"cost_model", costModel, "egress_model", "STACK_ESTIMATE", "validation", "experimental")
}
