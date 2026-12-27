// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/localapi"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
)

func verifyBSEGlobalHost(t *testing.T, parent context.Context, client *localapi.Client, endpoint string) {
	t.Helper()
	gate := os.Getenv("IRVIO_BSE_PRODUCT_GLOBAL_HOST")
	if gate == "" {
		return
	}
	if !regexp.MustCompile(`^C:\\IrvioBSELab\\global-host-[0-9a-f]{32}$`).MatchString(gate) {
		t.Fatal("invalid global host gate")
	}
	ctx, cancel := context.WithTimeout(parent, 240*time.Second)
	defer cancel()
	private, err := client.GetPrivateState(ctx, 0, 1)
	if err != nil || private.GetLocalPeerId() == "" {
		t.Fatal("host identity", err)
	}
	data, err := json.Marshal(map[string]string{"peer_id": private.GetLocalPeerId(), "upstream_country": "DE"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gate, "ready.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	observed := false
	var sharedBefore, sharedAfter uint64
	ticks := time.NewTicker(time.Second)
	defer ticks.Stop()
	for n := 0; ; n++ {
		status, err := client.GetStatus(ctx)
		if err != nil || status.GetState() != localv1.ConnectionState_CONNECTION_STATE_CONNECTED || status.GetConnection().GetExitCountryCode() != "DE" || !status.GetContributionEnabled() {
			t.Fatal("global host lost upstream/contribution", status, err)
		}
		stats, err := client.GetTrafficStats(ctx)
		if err != nil || stats.Clients == nil || stats.SharedUploadBytes == nil {
			t.Fatal("missing downstream counters", err)
		}
		if n == 0 {
			sharedBefore = stats.GetSharedUploadBytes()
		}
		sharedAfter = stats.GetSharedUploadBytes()
		if stats.GetClients() > 0 {
			observed = true
		}
		if os.Getenv("IRVIO_BSE_GLOBAL_STOP_FIRST") == "1" {
			if _, err := os.Stat(filepath.Join(gate, "downstream-active")); err == nil {
				if !observed || stats.GetClients() == 0 || sharedAfter <= sharedBefore {
					t.Fatal("active downstream not proven")
				}
				if err := client.Disconnect(ctx); err != nil {
					t.Fatal("host-first disconnect", err)
				}
				s, err := client.GetStatus(ctx)
				if err != nil || s.GetState() != localv1.ConnectionState_CONNECTION_STATE_DISCONNECTED {
					t.Fatal("host not idle", s, err)
				}
				t.Log("BSE_GLOBAL_HOST_FIRST_DISCONNECT_PASS")
				return
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		_, doneErr := os.Stat(filepath.Join(gate, "downstream-done"))
		if doneErr != nil && !os.IsNotExist(doneErr) {
			t.Fatal(doneErr)
		}
		done := doneErr == nil
		if n%5 == 0 || done {
			request, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := httpClient.Do(request)
			if err != nil {
				t.Fatal("concurrent upstream HTTP", err)
			}
			var body struct {
				Success bool   `json:"success"`
				Source  string `json:"observed_source"`
			}
			err = json.NewDecoder(http.MaxBytesReader(nil, response.Body, 4096)).Decode(&body)
			response.Body.Close()
			ip, _, splitErr := net.SplitHostPort(body.Source)
			if err != nil || splitErr != nil || response.StatusCode != 200 || !body.Success || ip != "192.168.23.2" {
				t.Fatal("wrong concurrent upstream egress", body, err)
			}
		}
		if done {
			if !observed || stats.GetClients() != 0 || sharedAfter <= sharedBefore {
				t.Fatal("downstream lifecycle/traffic not proven", observed, stats)
			}
			t.Logf("BSE_GLOBAL_HOST_DOWNSTREAM_RELEASE_PASS shared_bytes=%d", sharedAfter-sharedBefore)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("downstream fixture deadline")
		case <-ticks.C:
		}
	}
}
