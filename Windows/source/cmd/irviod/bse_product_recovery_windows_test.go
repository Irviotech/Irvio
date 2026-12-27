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

func verifyBSEProductWANRecovery(t *testing.T, parent context.Context, client *localapi.Client, target, endpoint string) {
	t.Helper()
	gate := os.Getenv("IRVIO_BSE_PRODUCT_WAN_RECOVERY")
	if gate == "" {
		return
	}
	if target == "" || !regexp.MustCompile(`^C:\\IrvioBSELab\\wan-recovery-[0-9a-f]{32}$`).MatchString(gate) {
		t.Fatal("invalid recovery fixture")
	}
	ctx, cancel := context.WithTimeout(parent, 150*time.Second)
	defer cancel()
	started := time.Now()
	if err := os.WriteFile(filepath.Join(gate, "ready"), []byte("connected\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("BSE_PRODUCT_RECOVERY_GATE %s", gate)
	for {
		if _, err := os.Stat(filepath.Join(gate, "paused")); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture pause deadline")
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Logf("BSE_PRODUCT_RECOVERY_PHASE paused elapsed=%s", time.Since(started))
	var state localv1.ConnectionState
	for {
		s, err := client.GetStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s.GetPrivateTargetPeerId() != target {
			t.Fatal("recovery changed private intent")
		}
		state = s.GetState()
		if state == localv1.ConnectionState_CONNECTION_STATE_RECOVERING || state == localv1.ConnectionState_CONNECTION_STATE_NO_EXIT {
			break
		}
		if state != localv1.ConnectionState_CONNECTION_STATE_CONNECTED {
			t.Fatal("unexpected loss state", state)
		}
		select {
		case <-ctx.Done():
			t.Fatal("exit loss not detected")
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Logf("BSE_PRODUCT_RECOVERY_PHASE loss_detected state=%s elapsed=%s", state, time.Since(started))
	stage := "recovering"
	if state == localv1.ConnectionState_CONNECTION_STATE_NO_EXIT {
		stage = "no-exit"
	}
	probeBSEProductWAN(t, ctx, client, stage, false, state)
	if err := os.WriteFile(filepath.Join(gate, "probed"), []byte(stage+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(gate, "resumed")); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture resume deadline")
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Logf("BSE_PRODUCT_RECOVERY_PHASE resumed elapsed=%s", time.Since(started))
	cancel()
	ctx, recoveryCancel := context.WithTimeout(parent, 120*time.Second)
	defer recoveryCancel()
	recoveryStarted := time.Now()
	for {
		s, err := client.GetStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s.GetPrivateTargetPeerId() != target {
			t.Fatal("restore changed private intent")
		}
		if s.GetState() == localv1.ConnectionState_CONNECTION_STATE_CONNECTED {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("exit did not recover")
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Logf("BSE_PRODUCT_RECOVERY_PHASE connected after_resume=%s elapsed=%s", time.Since(recoveryStarted), time.Since(started))
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal("recovered HTTP", err)
	}
	defer response.Body.Close()
	var body struct {
		Success bool   `json:"success"`
		Source  string `json:"observed_source"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, response.Body, 4096)).Decode(&body); err != nil {
		t.Fatal(err)
	}
	ip, _, err := net.SplitHostPort(body.Source)
	if err != nil || response.StatusCode != 200 || !body.Success || ip != "192.168.23.2" {
		t.Fatal("wrong recovered egress")
	}
	probeBSEProductWAN(t, ctx, client, "recovered", false, localv1.ConnectionState_CONNECTION_STATE_CONNECTED)
	t.Log("BSE_PRODUCT_PRIVATE_RECOVERY_HTTP_PASS")
}
