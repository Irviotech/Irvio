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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/exitselector"
	"github.com/libp2p/go-libp2p/core/peer"
)

type controlledFanout struct {
	RemoteSampler
	cut  atomic.Bool
	gate atomic.Pointer[chan struct{}]
}

func (s *controlledFanout) SampleRemote(ctx context.Context, id peer.ID, country string, n int, excluded []peer.ID) ([]Candidate, bool, error) {
	if gate := s.gate.Load(); gate != nil {
		select {
		case <-*gate:
		case <-ctx.Done():
			return nil, true, ctx.Err()
		}
	}
	if s.cut.Load() {
		return nil, true, context.DeadlineExceeded
	}
	return s.RemoteSampler.SampleRemote(ctx, id, country, n, excluded)
}

type releaseFixture struct {
	addr      string
	partition *controlledFanout
	clients   map[peer.ID]*RegistrationClient
	add       func()
}

func startReleaseFixture(t *testing.T, initial int) *releaseFixture {
	t.Helper()
	owner, key := newRendezvousHost(t)
	ingress, _ := newRendezvousHost(t)
	third, _ := newRendezvousHost(t)
	cfg := DefaultConfig()
	cfg.ObservedIPPolicy.AllowLoopback = true
	registry, err := NewRegistry(RegistryOptions{Config: cfg, ServerPeer: owner.ID(), ServerIncarnation: 1, Signer: key, Resolver: fixedCountryResolver{country: "DE"}, ControlAddresses: []string{hostControlAddress(t, owner)}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(ServiceOptions{Host: owner, Registry: registry, AuthorizeSample: allowSampleFrom(ingress.ID())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	now := time.Now()
	empty, _ := testRegistry(t, &now, fixedCountryResolver{country: "DE"})
	empty.config.Now = time.Now
	// The harness advances several user-visible operations without real idle intervals.
	empty.config.Admission.GETInterval = time.Millisecond
	sibling, err := NewService(ServiceOptions{Host: third, Registry: empty, AuthorizeSample: allowSampleFrom(ingress.ID())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sibling.Close() })
	connectRendezvousHosts(t, ingress, owner)
	connectRendezvousHosts(t, ingress, third)
	client, _ := NewClient(ingress, 2*time.Second)
	f, _ := NewVerifiedForwarder(client, 32)
	fan, err := NewFanoutSampler(FanoutSamplerOptions{Local: ingress.ID(), Client: client, Provider: StaticServerProvider{Peers: []peer.ID{owner.ID(), third.ID()}}, Forwarder: f})
	if err != nil {
		t.Fatal(err)
	}
	stand := &releaseFixture{partition: &controlledFanout{RemoteSampler: fan}, clients: make(map[peer.ID]*RegistrationClient)}
	front, err := NewService(ServiceOptions{Host: ingress, Registry: empty, RemoteSampler: stand.partition, Forwarder: f})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })
	stand.add = func() {
		exit, ek := newRendezvousHost(t)
		connectRendezvousHosts(t, exit, owner)
		reg, err := OpenRegistration(context.Background(), RegistrationClientOptions{Host: exit, Server: owner.ID(), SignedDescriptor: testSignedExit(t, ek, exit.ID(), time.Now(), 1, 1, true), Config: cfg, Handler: &echoSignalHandler{}})
		if err != nil {
			t.Fatal(err)
		}
		stand.clients[exit.ID()] = reg
		t.Cleanup(func() { _ = reg.Close(context.Background()) })
	}
	for range initial {
		stand.add()
	}
	stand.addr = hostControlAddress(t, ingress)
	return stand
}

// Opt-in loopback fixture; compile this same test against each release under comparison.
func TestReleaseInteropServer(t *testing.T) {
	dir := os.Getenv("IRVIO_INTEROP_DIR")
	if dir == "" {
		t.Skip("standalone release fixture")
	}
	addr := startReleaseFixture(t, 3).addr
	if err := os.WriteFile(filepath.Join(dir, "address.tmp"), []byte(addr), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "address.tmp"), filepath.Join(dir, "address")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("fixture not stopped by test driver")
}

type auditPath struct {
	events chan exitselector.ConnectionEvent
}

func (p *auditPath) Events() <-chan exitselector.ConnectionEvent { return p.events }
func (p *auditPath) Close() error                                { return nil }

// Exercise the real broker and selector; inject only the data-plane loss notification.
func TestPartialDiscoveryThroughLastReserveToFreshBatch(t *testing.T) {
	stand := startReleaseFixture(t, 3)
	h, _ := newRendezvousHost(t)
	ingress, err := peer.AddrInfoFromString(stand.addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.Connect(ctx, *ingress); err != nil {
		t.Fatal(err)
	}
	cl, _ := NewClient(h, 2*time.Second)
	forward, _ := NewVerifiedForwarder(cl, 32)
	p, err := NewCandidateProvider(h.ID(), cl, StaticServerProvider{Peers: []peer.ID{ingress.ID}}, forward)
	if err != nil {
		t.Fatal(err)
	}
	var offset atomic.Int64
	p.now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	paths := make(chan *auditPath, 8)
	connector := exitselector.ConnectorFunc(func(ctx context.Context, c exitselector.Candidate) (exitselector.ConnectResult, error) {
		carrier, err := p.BrokerCarrier(c)
		if err == nil {
			var b []byte
			b, err = carrier.Exchange(ctx, c.PeerID, []byte("setup"))
			if err == nil && string(b) != "response:setup" {
				err = errors.New("invalid reply")
			}
		}
		if err != nil {
			return exitselector.ConnectResult{Outcome: exitselector.OutcomeUnavailable}, err
		}
		path := &auditPath{events: make(chan exitselector.ConnectionEvent, 1)}
		paths <- path
		return exitselector.ConnectResult{Outcome: exitselector.OutcomeConnected, Connection: path}, nil
	})
	sel, err := exitselector.New(exitselector.DefaultConfig(h.ID(), "DE", p, MetadataProbe{Provider: p}, connector, func() bool { return true }, exitselector.UnderlayState{IPv4Usable: true, NetworkGeneration: 1}))
	if err != nil {
		t.Fatal(err)
	}
	if err := sel.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer sel.Close()
	wait := func(kind exitselector.EventType) {
		t.Helper()
		for {
			select {
			case <-ctx.Done():
				t.Fatalf("waiting for %v: %+v", kind, sel.Current())
			case event := <-sel.Events():
				if event.Type == kind {
					return
				}
			}
		}
	}
	wait(exitselector.EventActivePromoted)
	start := sel.Current()
	if start.Reserve == nil || start.Cold == nil {
		t.Fatalf("missing initial reserves: %+v", start)
	}
	stand.partition.cut.Store(true)
	offset.Store(int64(DefaultRoundLifetime + time.Second))
	if err := sel.RefreshNow(); err != nil {
		t.Fatal(err)
	}
	wait(exitselector.EventBackgroundRefreshCompleted)
	for i, want := range []*exitselector.CandidateEvaluation{start.Active, start.Reserve, start.Cold} {
		current := sel.Current().Active
		if current == nil || current.Candidate.PeerID != want.Candidate.PeerID {
			t.Fatalf("step %d lost reserve: %+v", i, sel.Current())
		}
		path := <-paths
		if err := stand.clients[want.Candidate.PeerID].Close(ctx); err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			for range 3 {
				stand.add()
			}
			stand.partition.cut.Store(false)
		}
		at := time.Now()
		path.events <- exitselector.ConnectionEvent{Type: exitselector.ConnectionFailed}
		wait(exitselector.EventActivePromoted)
		t.Logf("loss %d: %s -> %s via broker in %s", i+1, want.Candidate.PeerID, sel.Current().Active.Candidate.PeerID, time.Since(at))
		if i < 2 {
			wait(exitselector.EventBackgroundRefreshCompleted)
		}
	}
	end := sel.Current()
	if end.Active == nil || end.Reserve == nil || end.Cold == nil || sel.Stats().FreshBatchRequests != 1 {
		t.Fatalf("replacement batch: %+v; stats=%+v", end, sel.Stats())
	}
}

func TestFastSingleCandidateCannotHideSlowIndependentPeers(t *testing.T) {
	fast, slow := startReleaseFixture(t, 1), startReleaseFixture(t, 3)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	gate := make(chan struct{})
	slow.partition.gate.Store(&gate)
	h, _ := newRendezvousHost(t)
	var servers []peer.ID
	for _, s := range []*releaseFixture{fast, slow} {
		addr, err := peer.AddrInfoFromString(s.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err = h.Connect(ctx, *addr); err != nil {
			t.Fatal(err)
		}
		servers = append(servers, addr.ID)
	}
	c, _ := NewClient(h, 2*time.Second)
	f, _ := NewVerifiedForwarder(c, 32)
	p, err := NewCandidateProvider(h.ID(), c, StaticServerProvider{Peers: servers}, f)
	if err != nil {
		t.Fatal(err)
	}
	type reply struct {
		batch exitselector.CandidateBatch
		err   error
	}
	done := make(chan reply, 1)
	go func() {
		b, err := p.GetCandidates(ctx, exitselector.CandidateRequest{Country: "DE", Limit: 3})
		done <- reply{b, err}
	}()
	select {
	case got := <-done:
		close(gate)
		t.Fatalf("returned before sufficient peers: %+v", got)
	case <-time.After(250 * time.Millisecond):
	}
	close(gate)
	select {
	case got := <-done:
		if got.err != nil || len(got.batch.Candidates) != 3 {
			t.Fatalf("missing delayed alternatives: %+v", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestReleaseInteropClient(t *testing.T) {
	addr := os.Getenv("IRVIO_INTEROP_ADDR")
	if addr == "" {
		t.Skip("standalone release fixture")
	}
	if !strings.HasPrefix(addr, "/ip4/127.0.0.1/tcp/") {
		t.Fatal("only isolated loopback fixtures are allowed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h, _ := newRendezvousHost(t)
	server, err := peer.AddrInfoFromString(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Connect(ctx, *server); err != nil {
		t.Fatal(err)
	}
	c, _ := NewClient(h, 3*time.Second)
	f, _ := NewVerifiedForwarder(c, 32)
	p, err := NewCandidateProvider(h.ID(), c, StaticServerProvider{Peers: []peer.ID{server.ID}}, f)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := p.GetCandidates(ctx, exitselector.CandidateRequest{Country: "DE", Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	selection, err := exitselector.EvaluateBatch(ctx, batch, MetadataProbe{Provider: p}, exitselector.EvaluationConfig{LocalPeer: h.ID(), Country: "DE", ProbeConcurrency: 3, ProbeTimeout: time.Second, LatencyTolerance: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[peer.ID]bool{}
	for _, e := range []*exitselector.CandidateEvaluation{selection.Active, selection.Reserve, selection.Cold} {
		if e == nil || seen[e.Candidate.PeerID] {
			t.Fatal("missing independent candidate")
		}
		seen[e.Candidate.PeerID] = true
		route, err := p.BrokerCarrier(e.Candidate)
		if err != nil {
			t.Fatal(err)
		}
		got, err := route.Exchange(ctx, e.Candidate.PeerID, []byte("release-contract"))
		if err != nil || string(got) != "response:release-contract" {
			t.Fatalf("remote broker: %s %v", got, err)
		}
	}
	t.Logf("selected %d different peers; each answered through the remote ingress and its owner", len(seen))
}
