// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libprotocol "github.com/libp2p/go-libp2p/core/protocol"
)

type delayedSignalEcho struct {
	release chan struct{}
}

func (h delayedSignalEcho) HandleSignal(ctx context.Context, _ peer.ID, payload []byte) ([]byte, error) {
	if string(payload) == "slow" {
		select {
		case <-h.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return payload, nil
}

func TestLateSignalKeepsRegistration(t *testing.T) {
	server, key := newRendezvousHost(t)
	exit, exitKey := newRendezvousHost(t)
	connectRendezvousHosts(t, exit, server)
	cfg := DefaultConfig()
	cfg.ObservedIPPolicy.AllowLoopback = true
	cfg.Admission.RegisterBurst = 3 // initial registration plus two acknowledged updates
	cfg.PrepareTimeout, cfg.PendingTimeout = 50*time.Millisecond, 300*time.Millisecond
	registry, err := NewRegistry(RegistryOptions{Config: cfg, ServerPeer: server.ID(), ServerIncarnation: 1, Signer: key, Resolver: fixedCountryResolver{country: "NL"}, ControlAddresses: []string{hostControlAddress(t, server)}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(ServiceOptions{Host: server, Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	hold := delayedSignalEcho{make(chan struct{})}
	exitCfg := DefaultConfig()
	reg, err := OpenRegistration(context.Background(), RegistrationClientOptions{Host: exit, Server: server.ID(), Config: exitCfg, Handler: hold, SignedDescriptor: testSignedExit(t, exitKey, exit.ID(), time.Now(), 1, 1, true)})
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close(context.Background())
	original := reg.Snapshot()
	signal := func(payload string) error {
		from, _ := newRendezvousHost(t)
		connectRendezvousHosts(t, from, server)
		client, err := NewClient(from, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		id, err := NewRequestID(nil)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := client.Signal(context.Background(), server.ID(), &irviov1.RendezvousSignal{
			ProtocolVersion: ProtocolVersion, RequestHandle: id[:], TargetPeerId: []byte(exit.ID()), DeadlineUnixMilli: time.Now().Add(3 * time.Second).UnixMilli(),
			OwnerRoute: &irviov1.OwnerRoute{ServerPeerId: []byte(server.ID()), ServerIncarnation: original.ServerIncarnation, RegistrationId: original.RegistrationID[:], ControlAddresses: []string{hostControlAddress(t, server)}}, SignedMessage: []byte(payload),
		})
		if err == nil && string(reply.SignedMessage) != payload {
			t.Fatalf("wrong reply: %q", reply.SignedMessage)
		}
		return err
	}
	err = signal("slow")
	close(hold.release)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("first request did not time out at broker: %v", err)
	}
	if err := signal("next"); err != nil {
		t.Fatalf("second client lost the existing registration: %v", err)
	}
	if err := reg.Update(context.Background(), testSignedExit(t, exitKey, exit.ID(), time.Now(), 1, 2, true)); err != nil {
		t.Fatalf("update after late response: %v", err)
	}
	if snap := reg.Snapshot(); snap.Closed || snap.RegistrationID != original.RegistrationID || snap.ReceiptSequence <= original.ReceiptSequence {
		t.Fatalf("lost registration or update: %+v", snap)
	}
	channel := service.channelFor(exit.ID())
	if channel == nil {
		t.Fatal("no registration channel after the timeout")
	}
	// Hold the UPDATE write so the scoped error arrives before its real acknowledgement.
	next := testSignedExit(t, exitKey, exit.ID(), time.Now(), 1, 3, true)
	updateDone := make(chan error, 1)
	func() {
		reg.write.gate <- struct{}{}
		defer func() { <-reg.write.gate }()
		go func() { updateDone <- reg.Update(context.Background(), next) }()
		limit := time.Now().Add(2 * time.Second)
		for {
			reg.mu.Lock()
			pending := reg.update != nil
			reg.mu.Unlock()
			if pending {
				break
			}
			if time.Now().After(limit) {
				t.Fatal("UPDATE did not start")
			}
			time.Sleep(time.Millisecond)
		}
		id, err := NewRequestID(nil)
		if err != nil {
			t.Fatal(err)
		}
		service.writeErrorChannel(channel, id[:], irviov1.RendezvousErrorCode_RENDEZVOUS_ERROR_CODE_NOT_FOUND, "unknown signal request")
	}()
	if err := <-updateDone; err != nil {
		t.Fatalf("signal error completed unrelated UPDATE: %v", err)
	}
	if reg.Snapshot().ReceiptSequence != original.ReceiptSequence+2 {
		t.Fatal("UPDATE returned without its own receipt")
	}
	// Unscoped NOT_FOUND still means loss of the registration.
	service.writeErrorChannel(channel, nil, irviov1.RendezvousErrorCode_RENDEZVOUS_ERROR_CODE_NOT_FOUND, "registration not found")
	select {
	case <-reg.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("registration-wide failure ignored")
	}
}

func singleCountryDistributor(server peer.ID, now func() time.Time) *DiscoveryServerProvider {
	return &DiscoveryServerProvider{
		now: now, slots: make(chan struct{}, 1),
		inflight: make(map[string]*discoveryCall), negative: make(map[string]time.Time), refresh: make(map[string]time.Time),
		lookupOverride: func(context.Context, string) ([]peer.ID, error) { return []peer.ID{server}, nil },
	}
}

func TestCountryPollRetriesSlowStream(t *testing.T) {
	server, _ := newRendezvousHost(t)
	from, _ := newRendezvousHost(t)
	connectRendezvousHosts(t, from, server)
	unblock := make(chan struct{})
	defer close(unblock)
	var calls atomic.Int32
	server.SetStreamHandler(libprotocol.ID(AvailableCountriesProtocolID), func(stream network.Stream) {
		defer stream.Close()
		if _, err := readAvailableCountriesFrame(stream); err != nil {
			return
		}
		if calls.Add(1) == 2 {
			<-unblock
			return
		}
		_ = writeAvailableCountriesFrame(stream, &irviov1.AvailableCountriesFrame{Message: &irviov1.AvailableCountriesFrame_Response{
			Response: &irviov1.ListLocalAvailableCountriesResponse{ProtocolVersion: ProtocolVersion, CountryCodes: []string{"NL"}},
		}})
	})
	client, err := NewClient(from, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	clock := func() time.Time { return now }
	a, err := NewCountryAggregator(CountryAggregatorOptions{Local: from.ID(), Provider: singleCountryDistributor(server.ID(), clock), Client: client, Now: clock, PeerTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []AvailableCountriesStatus{AvailableCountriesReady, AvailableCountriesPartial, AvailableCountriesReady} {
		res, err := a.Get(context.Background(), false)
		if err != nil || res.Status != want || !slices.Equal(res.Codes, []string{"NL"}) || calls.Load() != int32(i+1) {
			t.Fatalf("poll %d: %+v err=%v RPCs=%d", i, res, err, calls.Load())
		}
		if i == 0 {
			now = now.Add(DefaultCountryObservationTTL - DefaultAvailableCountryTTL)
		} else {
			now = now.Add(DefaultAvailableCountryTTL + time.Second)
		}
	}
}

func TestCountryPollTimeoutKeepsDiscovery(t *testing.T) {
	for _, timeout := range []error{context.DeadlineExceeded, os.ErrDeadlineExceeded, ErrTimeout} {
		t.Run(timeout.Error(), func(t *testing.T) {
			now := time.Now()
			server := testPeerID(t)
			provider := singleCountryDistributor(server, func() time.Time { return now })
			fixture := &countryListerFixture{values: map[peer.ID][]string{server: {"NL"}}, errors: make(map[peer.ID]error)}
			a, err := NewCountryAggregator(CountryAggregatorOptions{Local: testPeerID(t), Provider: provider, Client: fixture, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			poll := func(want AvailableCountriesStatus, codes ...string) {
				t.Helper()
				got, err := a.Get(context.Background(), false)
				if err != nil || got.Status != want || !slices.Equal(got.Codes, codes) {
					t.Fatalf("poll %+v, err %v; want %v, %v", got, err, want, codes)
				}
			}
			poll(AvailableCountriesReady, "NL")
			now = now.Add(DefaultCountryObservationTTL - DefaultAvailableCountryTTL)
			fixture.errors[server] = timeout
			poll(AvailableCountriesPartial, "NL")
			delete(fixture.errors, server)
			now = now.Add(DefaultAvailableCountryTTL + time.Second)
			poll(AvailableCountriesReady, "NL")
			if fixture.calls != 3 {
				t.Fatalf("expected a live retry, got %d polls", fixture.calls)
			}
			for i := 0; i < 2; i++ {
				now = now.Add(DefaultAvailableCountryTTL)
				fixture.errors[server] = timeout
				poll(AvailableCountriesPartial, "NL")
				n, _ := provider.Snapshot()
				if n != 1-i {
					t.Fatalf("after %d consecutive timeouts cache=%d", i+1, n)
				}
			}
		})
	}
}
