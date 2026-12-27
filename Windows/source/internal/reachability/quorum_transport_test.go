// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package reachability

import (
	"context"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"testing"
	"time"
)

func TestFourHostQuorumSurvivesOneVerifierLoss(t *testing.T) {
	subjectKey, subject := keyAndHost(t)
	var targets []peer.AddrInfo
	var verifiers []host.Host
	var services []*Service
	var ids []peer.ID
	for i := 0; i < 3; i++ {
		key, h := keyAndHost(t)
		service, err := NewService(ServiceConfig{Host: h, PrivateKey: key, Challenger: &testChallenger{key: key}, ObservedIP: ObservedIPPolicy{AllowLoopback: true}})
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()
		services = append(services, service)
		targets = append(targets, peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()})
		verifiers = append(verifiers, h)
		ids = append(ids, h.ID())
	}
	// The deployed verifier requester opens a fresh family-bound host, not the inbound challenge connection.
	requester, err := NewFamilyRequester(subjectKey, 0, targets)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientConfig{Host: subject, Requester: requester, MaxPending: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := NewController(ControllerConfig{Subject: subject.ID(), Attestor: client})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	request := VerificationRequest{Family: irviov1.ReachabilityFamily_REACHABILITY_FAMILY_IPV4, ExternalPort: tcpPort(t, subject), NetworkGeneration: 1, PublicEpoch: 1, Verifiers: ids}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Enable(ctx, request); err != nil {
		t.Fatal(err)
	}
	if err := verifiers[0].Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		for _, service := range services {
			for {
				service.mu.Lock()
				active := service.active
				service.mu.Unlock()
				if active == 0 {
					break
				}
				if ctx.Err() != nil {
					t.Fatal("previous verifier attempt did not finish")
				}
				time.Sleep(time.Millisecond)
			}
		}
		attempt, stop := context.WithTimeout(ctx, time.Second)
		result := c.collect(attempt, request)
		stop()
		if result.err != nil {
			t.Fatalf("renewal %d: %v", i, result.err)
		}
		if err := c.complete(c.Snapshot().Generation, request, result); err != nil {
			t.Fatal(err)
		}
		if !c.Snapshot().Ready(time.Now()) {
			t.Fatal("quorum lost")
		}
	}
}
