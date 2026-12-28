// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/awgbinding"
	"github.com/Irviodotnet/Irvio/internal/icesession"
	"github.com/Irviodotnet/Irvio/internal/icesignal"
	"github.com/Irviodotnet/Irvio/internal/protocol"
	"github.com/Irviodotnet/Irvio/internal/sessionestablish"
	"github.com/Irviodotnet/Irvio/internal/transportgen"
	"github.com/Irviodotnet/Irvio/internal/tunnellease"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"github.com/libp2p/go-libp2p/core/peer"
)

type m12TestTransport struct {
	TransportLifecycle
	generation *transportgen.Generation
}

func (m m12TestTransport) Current() *transportgen.Generation { return m.generation }

type m12TimeoutPlane struct{ exitConstructionSpy }

func (*m12TimeoutPlane) discardPending(tunnellease.SessionToken, peer.ID) error { return nil }

func TestM12SilentInitiatorReleasesAcceptSlot(t *testing.T) {
	if testing.Short() {
		t.Skip("uses the real M12 activation deadline")
	}
	t.Parallel()
	client, exit := newRuntimeHost(t), newRuntimeHost(t)
	gen := newRuntimeGeneration(t)
	remote, err := newRuntimeGeneration(t).NewPreparedSession(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	now := time.Now().UTC().Truncate(time.Second)
	signed, err := protocol.SealAnnouncement(client.Peerstore().PrivKey(client.ID()), &irviov1.NodeAnnouncement{
		ProtocolVersion: protocol.ProtocolVersion, NodeId: []byte(client.ID()),
		SessionEpoch: bytes.Repeat([]byte{7}, protocol.SessionEpochSize),
		Incarnation:  1, Sequence: 1, Capabilities: protocol.CapDiscovery,
		AwgPublicKey: bytes.Repeat([]byte{8}, 32), AwgKeyEpoch: 1,
		CreatedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(time.Hour).Unix(),
		SessionFeatures: []string{"session-establish-v1", "session-control-v1"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := sessionestablish.BindingFromSignedAnnouncement(signed, client.ID(), now)
	if err != nil {
		t.Fatal(err)
	}
	pool := tunnellease.DefaultConfig(exit.ID())
	pool.IPv4Pool = netip.MustParsePrefix("10.17.0.0/24")
	allocator, err := tunnellease.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	plane := &m12TimeoutPlane{}
	lifecycle, err := tunnellease.NewLifecycle(tunnellease.DefaultLifecycleConfig(allocator, plane))
	if err != nil {
		t.Fatal(err)
	}
	defer lifecycle.Close(context.Background())
	signal := icesignal.DefaultConfig()
	signal.Validation.AllowLoopback = true
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	server := &ExitServer{ctx: ctx, slots: make(chan struct{}, 1), plane: plane, lifecycle: lifecycle,
		config: ExitServerConfig{LocalPeer: exit.ID(), Transports: m12TestTransport{generation: gen},
			Bindings: BindingResolver{Registry: awgbinding.NewRegistry()}, SignalConfig: signal,
			Validation: signal.Validation, RequestTimeout: time.Second, Logger: slog.New(slog.NewTextHandler(&logs, nil))}}
	services := &m12ExitServices{server: server}
	defer services.workers.Wait()
	defer cancel()
	id, err := icesession.NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	offer := icesignal.Offer{SessionID: id, Initiator: client.ID(), Responder: exit.ID(),
		Purpose: icesession.PurposeExit, Role: icesession.RoleControlling, Description: remote.LocalDescription(),
		CreatedAt: now, ExpiresAt: now.Add(signal.DescriptionTTL)}
	end := sessionestablish.EndPeerContext{RemotePeer: client.ID(), ClientDescriptor: descriptor, ExitNetworkGeneration: uint64(gen.ID())}
	request, stop := context.WithCancel(ctx)
	answer, err := (m12OfferProcessor{services: services}).ProcessOffer(request, end,
		&irviov1.SessionOffer{AwgProfileHash: services.profile[:], IceOffer: icesignal.OfferToProto(offer)})
	stop()
	if err != nil {
		t.Fatal(err)
	}
	// The initiator never dials; only the activation deadline should unblock Accept.
	done := make(chan struct{})
	go func() { services.workers.Wait(); close(done) }()
	select {
	case <-done:
		if time.Now().Before(answer.ActivationDeadline) || !bytes.Contains(logs.Bytes(), []byte("context deadline exceeded")) {
			t.Fatalf("accept did not reach the activation deadline: %s", logs.String())
		}
	case <-time.After(time.Until(answer.ActivationDeadline) + 3*time.Second):
		t.Fatalf("accept still blocked after expiry: slots=%d", len(server.slots))
	}
	if len(server.slots) != 0 || len(lifecycle.Status()) != 0 || ctx.Err() != nil {
		t.Fatal("attempt cleanup must release the slot and lease without shutting down the exit")
	}
}
