// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/localapi"
	"github.com/Irviodotnet/Irvio/internal/productbootstrap"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
)

func verifyBSEGlobalDownstream(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	client, err := localapi.Dial(ctx, localapi.DefaultSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if os.Getenv("IRVIO_BSE_GLOBAL_STOP_FIRST") == "1" {
		probe, err := net.DialTimeout("tcp4", "1.1.1.1:443", 3*time.Second)
		if err != nil {
			t.Fatal("WAN TCP baseline unavailable", err)
		}
		probe.Close()
	}
	defer func() {
		c, stop := context.WithTimeout(context.Background(), 40*time.Second)
		defer stop()
		if err := client.Disconnect(c); err != nil {
			t.Error(err)
			return
		}
		if err := client.Shutdown(c); err != nil {
			t.Error(err)
		}
	}()
	var ready struct {
		Bootstrap string `json:"bootstrap"`
	}
	data, err := os.ReadFile(os.Getenv("IRVIO_BSE_CROSS_READY"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &ready); err != nil {
		t.Fatal(err)
	}
	var host struct {
		Peer string `json:"peer_id"`
	}
	data, err = os.ReadFile(`C:\IrvioBSELab\global-host-ready.json`)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &host); err != nil || host.Peer == "" {
		t.Fatal("host identity", err)
	}
	expected, err := os.ReadFile(`C:\IrvioBSELab\global-host-egress.txt`)
	if err != nil || net.ParseIP(strings.TrimSpace(string(expected))) == nil {
		t.Fatal("host egress", err)
	}
	bundle, err := productbootstrap.FromMultiaddrs([]string{ready.Bootstrap}, uint64(time.Now().UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	code, err := productbootstrap.Encode(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.ImportBootstrapBundle(ctx, code); err != nil {
		t.Fatal(err)
	}
	if err = client.Connect(ctx, "FR"); err != nil {
		t.Fatal(err)
	}
	for {
		status, err := client.GetStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if status.GetState() == localv1.ConnectionState_CONNECTION_STATE_CONNECTED {
			if status.GetConnection().GetExitCountryCode() != "FR" {
				t.Fatal("wrong country")
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("downstream connection deadline")
		case <-time.After(200 * time.Millisecond):
		}
	}
	logData, err := os.ReadFile(os.Getenv("IRVIO_BSE_DAEMON_LOG"))
	if err != nil {
		t.Fatal("daemon identity evidence", err)
	}
	found := false
	for _, line := range strings.Split(string(logData), "\n") {
		var r struct {
			Message string `json:"msg"`
			Peer    string `json:"peer_id"`
		}
		if json.Unmarshal([]byte(line), &r) == nil && r.Message == "BROKERED_ICE_CONNECTED" && r.Peer == host.Peer {
			found = true
		}
	}
	if !found {
		t.Fatal("selected Windows host identity not proven")
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	hc := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	for i := 0; i < 5; i++ {
		request, err := http.NewRequestWithContext(ctx, "GET", "https://checkip.amazonaws.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := hc.Do(request)
		if err != nil {
			t.Fatal("downstream HTTPS", err)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 128))
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || strings.TrimSpace(string(body)) != strings.TrimSpace(string(expected)) {
			t.Fatal("unexpected downstream egress", err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Second):
		}
	}
	t.Log("BSE_GLOBAL_DOWNSTREAM_HOST_IDENTITY_AND_HTTPS_PASS")
	if os.Getenv("IRVIO_BSE_GLOBAL_STOP_FIRST") == "1" {
		for {
			s, err := client.GetStatus(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if s.GetState() == localv1.ConnectionState_CONNECTION_STATE_RECOVERING || s.GetState() == localv1.ConnectionState_CONNECTION_STATE_NO_EXIT {
				break
			}
			if s.GetState() != localv1.ConnectionState_CONNECTION_STATE_CONNECTED {
				t.Fatal("unexpected downstream state", s)
			}
			select {
			case <-ctx.Done():
				t.Fatal("host loss not detected")
			case <-time.After(200 * time.Millisecond):
			}
		}
		probe, err := net.DialTimeout("tcp4", "1.1.1.1:443", 3*time.Second)
		if err == nil {
			probe.Close()
			t.Fatal("WAN TCP available after host loss")
		}
		t.Log("BSE_GLOBAL_HOST_LOSS_FAIL_CLOSED_PASS")
	}
}
