// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"context"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libprotocol "github.com/libp2p/go-libp2p/core/protocol"
	"io"
	"testing"
	"time"
)

type firstDialBlockedHost struct {
	host.Host
	calls int
}

func (h *firstDialBlockedHost) ID() peer.ID {
	if h.Host != nil {
		return h.Host.ID()
	}
	return "client"
}
func (h *firstDialBlockedHost) NewStream(ctx context.Context, id peer.ID, ps ...libprotocol.ID) (network.Stream, error) {
	h.calls++
	if h.calls == 1 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if h.Host != nil {
		return h.Host.NewStream(ctx, id, ps...)
	}
	return nil, io.EOF
}

func TestRegistrationRepairReservesAlternateAttempts(t *testing.T) {
	h := &firstDialBlockedHost{}
	m, err := NewRegistrationManager(RegistrationManagerOptions{Host: h, Servers: StaticServerProvider{Peers: []peer.ID{"s1", "s2", "s3"}}, SignedDescriptor: func() []byte { return []byte{1} }, Handler: &echoSignalHandler{seen: make(chan []byte, 1)}, Config: DefaultConfig(), OperationTimeout: 120 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	m.ctx = context.Background()
	start := time.Now()
	m.reconcile()
	if h.calls != 3 {
		t.Fatalf("attempted %d of 3", h.calls)
	}
	if time.Since(start) > 300*time.Millisecond {
		t.Fatal("exceeded overall budget")
	}
}

func TestRegistrationRepairBlackholeThenRealServer(t *testing.T) {
	config := DefaultConfig()
	config.ObservedIPPolicy.AllowLoopback = true
	exit, exitKey := newRendezvousHost(t)
	var peers []peer.ID
	for i := 0; i < 3; i++ {
		server, key := newRendezvousHost(t)
		registry, err := NewRegistry(RegistryOptions{Config: config, ServerPeer: server.ID(), ServerIncarnation: 1, Signer: key, Resolver: fixedCountryResolver{country: "NL"}, ControlAddresses: []string{hostControlAddress(t, server)}})
		if err != nil {
			t.Fatal(err)
		}
		service, err := NewService(ServiceOptions{Host: server, Registry: registry})
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()
		connectRendezvousHosts(t, exit, server)
		peers = append(peers, server.ID())
	}
	h := &firstDialBlockedHost{Host: exit}
	signed := testSignedExit(t, exitKey, exit.ID(), time.Now(), 1, 1, true)
	m, err := NewRegistrationManager(RegistrationManagerOptions{Host: h, Servers: StaticServerProvider{Peers: peers}, SignedDescriptor: func() []byte { return signed }, Handler: &echoSignalHandler{seen: make(chan []byte, 1)}, Config: config, OperationTimeout: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	m.ctx = context.Background()
	m.reconcile()
	defer func() {
		for _, r := range m.active {
			_ = r.Close(context.Background())
		}
	}()
	if m.Snapshot().Active != 2 {
		t.Fatalf("healthy alternatives not registered in same cycle: %+v", m.Snapshot())
	}
}
