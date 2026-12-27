// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestRegistrationCapacityIndependentOfRPCs(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(map[bool]string{false: "global", true: "private"}[private], func(t *testing.T) {
			server, key := newRendezvousHost(t)
			from, _ := newRendezvousHost(t)
			connectRendezvousHosts(t, from, server)
			cfg := DefaultConfig()
			cfg.MaxRegistrations = 2
			cfg.ObservedIPPolicy.AllowLoopback = true
			cfg.Admission.RegisterBurst = 6
			options := RegistryOptions{Config: cfg, ServerPeer: server.ID(), ServerIncarnation: 4, Signer: key, ControlAddresses: []string{hostControlAddress(t, server)}, Resolver: fixedCountryResolver{country: "NL"}}
			newRegistry, newService := NewRegistry, NewService
			if private {
				newRegistry, newService = NewPrivateRegistry, NewPrivateService
			}
			registry, err := newRegistry(options)
			privateMust(t, err)
			service, err := newService(ServiceOptions{Host: server, Registry: registry, MaxHandlers: 1, AuthorizeSample: func(context.Context, peer.ID) error { return nil }})
			privateMust(t, err)
			defer service.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			locator := [32]byte{7}
			newExit := func() RegistrationClientOptions {
				exit, ek := newRendezvousHost(t)
				connectRendezvousHosts(t, exit, server)
				signed := testSignedExit(t, ek, exit.ID(), time.Now(), 1, 1, true)
				if private {
					signed = signedPrivateExit(t, ek, exit.ID(), time.Now(), 1)
				}
				return RegistrationClientOptions{Host: exit, Server: server.ID(), Config: cfg, SignedDescriptor: signed, Handler: &echoSignalHandler{}}
			}
			open := func(o RegistrationClientOptions) (*RegistrationClient, error) {
				if private {
					return OpenPrivateRegistration(ctx, o, locator)
				}
				return OpenRegistration(ctx, o)
			}
			first, second, spare := newExit(), newExit(), newExit()
			a, err := open(first)
			privateMust(t, err)
			defer a.Close(ctx)
			client, err := NewClient(from, time.Second)
			privateMust(t, err)
			var cand Candidate
			if private {
				cand, err = client.LookupPrivate(ctx, server.ID(), first.Host.ID(), locator)
				privateMust(t, err)
			} else {
				codes, err := client.ListLocalAvailableCountries(ctx, server.ID())
				privateMust(t, err)
				if !slices.Equal(codes, []string{"NL"}) {
					t.Fatalf("countries: %v", codes)
				}
				found, _, err := client.GetCandidates(ctx, server.ID(), "NL", 1, nil)
				privateMust(t, err)
				if len(found) != 1 {
					t.Fatalf("GET candidates: %d", len(found))
				}
				cand = found[0]
				found, _, err = client.SampleLocal(ctx, server.ID(), "NL", 1, nil)
				privateMust(t, err)
				if len(found) != 1 {
					t.Fatalf("SAMPLE candidates: %d", len(found))
				}
			}
			b, err := open(second)
			privateMust(t, err)
			defer b.Close(ctx)
			if r, err := open(spare); !errors.Is(err, ErrBusy) {
				if r != nil {
					r.Close(ctx)
				}
				t.Fatalf("expected registration cap: %v", err)
			}
			id, err := NewRequestID(nil)
			privateMust(t, err)
			route := cand.Routes[0]
			msg := &irviov1.RendezvousSignal{ProtocolVersion: ProtocolVersion, RequestHandle: id[:], TargetPeerId: []byte(first.Host.ID()), OwnerRoute: &irviov1.OwnerRoute{ServerPeerId: []byte(route.ServerPeer), ServerIncarnation: route.ServerIncarnation, RegistrationId: route.RegistrationID[:], ControlAddresses: route.ControlAddresses}, SignedMessage: []byte("test"), DeadlineUnixMilli: time.Now().Add(time.Second).UnixMilli()}
			var reply *irviov1.RendezvousSignal
			if private {
				reply, err = client.SignalPrivate(ctx, route, msg)
			} else {
				reply, err = client.Signal(ctx, server.ID(), msg)
			}
			privateMust(t, err)
			if string(reply.SignedMessage) != "response:test" {
				t.Fatal("no broker reply")
			}
			replacement, err := open(first)
			privateMust(t, err)
			defer replacement.Close(ctx)
			select {
			case <-a.Done():
			case <-ctx.Done():
				t.Fatal("old registration not fenced")
			}
			item, ok := registry.Lookup(first.Host.ID())
			if !ok || item.Owner.RegistrationID != replacement.Snapshot().RegistrationID {
				t.Fatal("replacement lost its seat")
			}
			privateMust(t, b.Close(ctx))
			for {
				r, err := open(spare)
				if err == nil {
					defer r.Close(ctx)
					break
				}
				if !errors.Is(err, ErrBusy) || ctx.Err() != nil {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestRegistrationSeatFencesReplacement(t *testing.T) {
	s := &Service{registry: &Registry{config: Config{MaxRegistrations: 1}}, channels: make(map[peer.ID]*registrationChannel), opening: make(map[peer.ID]bool)}
	const a, b peer.ID = "a", "b"
	old, next := &registrationChannel{}, &registrationChannel{}
	if !s.reserveChannel(a) || s.reserveChannel(a) || s.reserveChannel(b) {
		t.Fatal("setup did not reserve exactly one seat")
	}
	s.finishChannel(a, old)
	if !s.reserveChannel(a) {
		t.Fatal("replacement cannot start at capacity")
	}
	s.finishChannel(a, nil)
	if s.channelFor(a) != old || s.reserveChannel(b) {
		t.Fatal("failed setup displaced incumbent")
	}
	if !s.reserveChannel(a) {
		t.Fatal("failed setup did not release admission")
	}
	s.removeChannel(a, old)
	if s.reserveChannel(b) {
		t.Fatal("old cleanup took replacement's seat")
	}
	s.finishChannel(a, next)
	s.removeChannel(a, old)
	if s.channelFor(a) != next {
		t.Fatal("late cleanup removed new channel")
	}
	s.removeChannel(a, next)
	if !s.reserveChannel(b) {
		t.Fatal("seat leaked after close")
	}
	s.finishChannel(b, nil)
	if len(s.channels) != 0 || len(s.opening) != 0 {
		t.Fatal("failed admission leaked a seat")
	}
}

func TestRegistrationLossIgnoresReplacedClient(t *testing.T) {
	oldCtx, cancel := context.WithCancel(context.Background())
	cancel()
	old := &RegistrationClient{context: oldCtx}
	current := &RegistrationClient{context: context.Background()}
	m := &RegistrationManager{ctx: context.Background(), active: map[peer.ID]*RegistrationClient{"server": current}, wake: make(chan struct{}, 1)}
	m.watchers.Add(1)
	m.watchRegistration("server", old)
	if m.Snapshot().Active != 1 || len(m.wake) != 0 {
		t.Fatal("stale watcher touched replacement or triggered repair")
	}
	m.active["server"] = old
	if m.Snapshot().Active != 0 {
		t.Fatal("closed registration reported as active before reconciliation")
	}
}

func TestGlobalRegistrationRepairWakesOnChannelLoss(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ObservedIPPolicy.AllowLoopback = true
	exit, ek := newRendezvousHost(t)
	servers := map[peer.ID]*Service{}
	var ids []peer.ID
	for range MaxExitRegistrations + 1 {
		h, k := newRendezvousHost(t)
		reg, err := NewRegistry(RegistryOptions{Config: cfg, ServerPeer: h.ID(), ServerIncarnation: 1, Signer: k, Resolver: fixedCountryResolver{country: "NL"}, ControlAddresses: []string{hostControlAddress(t, h)}})
		privateMust(t, err)
		s, err := NewService(ServiceOptions{Host: h, Registry: reg})
		privateMust(t, err)
		defer s.Close()
		connectRendezvousHosts(t, exit, h)
		servers[h.ID()] = s
		ids = append(ids, h.ID())
	}
	signed := testSignedExit(t, ek, exit.ID(), time.Now(), 1, 1, true)
	m, err := NewRegistrationManager(RegistrationManagerOptions{Config: cfg, Host: exit, Servers: StaticServerProvider{Peers: ids}, SignedDescriptor: func() []byte { return signed }, Handler: &echoSignalHandler{}, OperationTimeout: time.Second})
	privateMust(t, err)
	privateMust(t, m.Start(context.Background()))
	defer m.Close(context.Background())
	full := func(dead peer.ID) RegistrationManagerSnapshot {
		t.Helper()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		for {
			select {
			case got := <-m.Events():
				if got.Active == MaxExitRegistrations && !slices.Contains(got.Servers, dead) {
					return got
				}
			case <-timer.C:
				t.Fatalf("no prompt repair; current=%+v", m.Snapshot())
			}
		}
	}
	initial := full("")
	lost := initial.Servers[0]
	privateMust(t, servers[lost].Close())
	after := full(lost)
	for _, id := range after.Servers {
		if _, ok := servers[id].registry.Lookup(exit.ID()); !ok {
			t.Fatalf("no live registration at %v", id)
		}
	}
}
