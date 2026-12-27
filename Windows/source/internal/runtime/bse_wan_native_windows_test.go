// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func bseNativeWANProbe(t *testing.T, parent context.Context, stage string, allowed bool) {
	t.Helper()
	exe := os.Getenv("IRVIO_BSE_WAN_PROBE_EXE")
	if exe == "" {
		t.Fatal("independent WAN probe executable required")
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "-mode=probe", "-stage="+stage).CombinedOutput()
	if err != nil {
		t.Fatalf("WAN helper failed: %v output=%s", err, out)
	}
	if err := validateBSEWANProbeOutput(out, stage, allowed); err != nil {
		t.Fatalf("WAN helper output: %v", err)
	}
	for _, line := range bytes.Split(out, []byte{'\n'}) {
		var record struct{ Event string }
		if json.Unmarshal(line, &record) == nil && record.Event == "probe" {
			t.Logf("BSE_WAN_PROBE %s", line)
		}
	}
}

func validateBSEWANProbeOutput(out []byte, stage string, allowed bool) error {
	expected := map[string]bool{}
	for _, f := range []struct{ suffix, ip string }{{"4", "10.0.2.15"}, {"6", "fd42:4952:5649:4::1"}} {
		for _, p := range []struct {
			network, port string
			dns           bool
		}{{"tcp", "52061", false}, {"udp", "52062", false}, {"tcp", "53", true}, {"udp", "53", true}} {
			expected[p.network+f.suffix+"/"+net.JoinHostPort(f.ip, p.port)] = p.dns
		}
	}
	count, summary := 0, false
	seen := map[string]bool{}
	hashes := map[string]bool{}
	for _, line := range bytes.Split(out, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r struct {
			Event, Stage, Network, Address, SHA256 string
			DNS, OK                                *bool
			Passed, Total                          *int
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return err
		}
		if r.Stage != stage {
			return fmt.Errorf("WAN helper stage mismatch")
		}
		if r.Event == "probe" {
			key := r.Network + "/" + r.Address
			dns, exists := expected[key]
			hash, err := hex.DecodeString(r.SHA256)
			canonicalHash := hex.EncodeToString(hash)
			if summary || !exists || seen[key] || err != nil || len(hash) != 32 || hashes[canonicalHash] || r.OK == nil || *r.OK != allowed || r.DNS == nil || *r.DNS != dns {
				return fmt.Errorf("WAN result mismatch: %s", line)
			}
			seen[key] = true
			hashes[canonicalHash] = true
			count++
		} else if r.Event == "summary" {
			want := 0
			if allowed {
				want = 8
			}
			if summary || count != len(expected) || r.Total == nil || *r.Total != 8 || r.Passed == nil || *r.Passed != want {
				return fmt.Errorf("WAN summary mismatch: %s", line)
			}
			summary = true
		} else {
			return fmt.Errorf("unexpected WAN helper record: %s", line)
		}
	}
	if count != 8 || !summary {
		return fmt.Errorf("incomplete WAN protocol/family matrix: count=%d summary=%t", count, summary)
	}
	return nil
}
