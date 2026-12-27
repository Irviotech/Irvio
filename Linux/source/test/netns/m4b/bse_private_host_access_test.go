// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux

package m4b

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/localapi"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
)

type privateHostAccessFriend struct{ peerID, namespace string }

func checkBSEPrivateHostAccess(t *testing.T, ctx context.Context, lab *lab, host *localapi.Client, clientID, hostNS, clientNS string, others ...privateHostAccessFriend) {
	t.Helper()
	state, err := host.GetPrivateState(ctx, 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	address, err := netip.ParseAddr(state.GetHostAccessAddress())
	if err != nil || !address.Is4() {
		t.Fatalf("missing host tunnel address: %v", err)
	}
	ready := filepath.Join(lab.artifactDir, "bse-host-access-ready")
	server := lab.startChild("bse-host-access", hostNS, os.Getenv("HYDRA_M7_INTERNET"),
		"--mode", "server", "--listen4", address.String(), "--http-port", "22",
		"--tcp-ports", "3389,5900,18082", "--udp-port", "3389", "--ready", ready,
		"--release", filepath.Join(lab.artifactDir, "bse-host-access-release"),
		"--observations", filepath.Join(lab.artifactDir, "bse-host-access.jsonl"))
	readyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := waitForChildFile(readyCtx, server, ready); err != nil {
		t.Fatal(err)
	}
	probe := func(namespace, kind string, port uint16, allowed bool) {
		t.Helper()
		result, err := tryM7Probe(t, lab, namespace, kind, netip.AddrPortFrom(address, port), "--probe-timeout", "1s")
		if allowed && (err != nil || !result.Success) {
			t.Fatalf("host access %s/%d not usable: %+v %v", kind, port, result, err)
		}
		if !allowed && err == nil && result.Success {
			t.Fatalf("host access unexpectedly allowed %s/%d", kind, port)
		}
	}
	// Prove every listener is alive before interpreting a remote rejection as policy.
	for _, item := range []struct {
		kind string
		port uint16
	}{{"http", 22}, {"tcp", 3389}, {"tcp", 5900}, {"tcp", 18082}, {"udp", 3389}} {
		probe(hostNS, item.kind, item.port, true)
	}
	friends := append([]privateHostAccessFriend{{peerID: clientID, namespace: clientNS}}, others...)
	// Grant each friend alone, then revoke all without ending their Internet leases.
	for selected := -1; selected <= len(friends); selected++ {
		for index, friend := range friends {
			if _, err := host.PrivateCommand(ctx, &localv1.PrivateCommand{Action: localv1.PrivateAction_PRIVATE_ACTION_SET_HOST_ACCESS, PeerId: friend.peerID, AllowHostAccess: index == selected}); err != nil {
				t.Fatal(err)
			}
		}
		for index, friend := range friends {
			enabled := index == selected
			probe(friend.namespace, "http", 22, enabled)
			probe(friend.namespace, "tcp", 3389, enabled)
			probe(friend.namespace, "tcp", 5900, enabled)
			probe(friend.namespace, "udp", 3389, false)
			probe(friend.namespace, "tcp", 18082, false)
		}
	}
	t.Logf("BSE private host services: independent grants/revocations for %d friends; unrelated TCP and UDP remain denied", len(friends))
}
