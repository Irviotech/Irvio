// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/localapi"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
)

func probeBSEProductWAN(t *testing.T, parent context.Context, client *localapi.Client, stage string, allowed bool, expected localv1.ConnectionState) {
	t.Helper()
	if os.Getenv("IRVIO_BSE_PRODUCT_WAN_PROBE") != "1" {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	checkState := func() {
		status, err := client.GetStatus(ctx)
		if err != nil || status.GetState() != expected {
			t.Fatalf("WAN probe stage %s is not stable: state=%v err=%v", stage, status.GetState(), err)
		}
	}
	checkState()
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := exec.CommandContext(ctx, `C:\IrvioBSELab\bse-product-wan-oracle.exe`, "-mode=probe", "-stage="+stage, "-ipv4=198.18.66.2", "-ipv6=fd42:4952:5649:66::2").CombinedOutput()
		done <- result{out, err}
	}()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var output []byte
monitor:
	for {
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatalf("WAN probe process: %v %s", r.err, r.out)
			}
			output = r.out
			break monitor
		case <-ticker.C:
			checkState()
		case <-ctx.Done():
			t.Fatal("WAN probe deadline", ctx.Err())
		}
	}
	checkState()
	expectedMatrix := map[string]bool{}
	for _, f := range []struct{ family, ip string }{{"4", "198.18.66.2"}, {"6", "fd42:4952:5649:66::2"}} {
		for _, p := range []struct{ protocol, port string }{{"tcp", "52061"}, {"udp", "52062"}, {"tcp", "53"}, {"udp", "53"}} {
			expectedMatrix[p.protocol+f.family+"/"+net.JoinHostPort(f.ip, p.port)] = p.port == "53"
		}
	}
	seen, hashes := map[string]bool{}, map[string]bool{}
	summary := false
	for _, line := range bytes.Split(output, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r struct {
			Event, Stage, Network, Address, SHA256 string
			OK, DNS                                *bool
			Passed, Total                          *int
		}
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		if r.Stage != stage {
			t.Fatal("wrong WAN stage")
		}
		switch r.Event {
		case "probe":
			key := r.Network + "/" + r.Address
			dns, found := expectedMatrix[key]
			hash, err := hex.DecodeString(r.SHA256)
			canonical := hex.EncodeToString(hash)
			if summary || !found || seen[key] || err != nil || len(hash) != 32 || hashes[canonical] || r.OK == nil || *r.OK != allowed || r.DNS == nil || *r.DNS != dns {
				t.Fatalf("WAN probe mismatch: %s", line)
			}
			seen[key], hashes[canonical] = true, true
			t.Logf("BSE_PRODUCT_WAN_PROBE %s", line)
		case "summary":
			want := 0
			if allowed {
				want = 8
			}
			if summary || len(seen) != 8 || r.Total == nil || *r.Total != 8 || r.Passed == nil || *r.Passed != want {
				t.Fatal("WAN summary mismatch")
			}
			summary = true
		default:
			t.Fatal("unknown WAN record")
		}
	}
	if !summary {
		t.Fatal("missing WAN summary")
	}
}
