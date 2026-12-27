// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/Irviodotnet/Irvio/internal/awgbinding"
	"github.com/Irviodotnet/Irvio/internal/icesession"
	"github.com/Irviodotnet/Irvio/internal/icesignal"
	"github.com/Irviodotnet/Irvio/internal/transportgen"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/libp2p/go-libp2p/core/peer"
)

func runtimeBSEFixture(t *testing.T) (awg.ObfuscationConfig, *awg.BSEConfig) {
	t.Helper()
	o := DefaultProductionObfuscation()
	o.CookiePadding, o.TransportPadding = 16, 25
	o.HeaderProtection = awg.HeaderProtectionKey{1}
	d, err := bse.NewSendDomain(1000000, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	return o, &awg.BSEConfig{Domain: d, LocalRX: c, OuterMTU: 1400}
}

type unusedBSEProvider struct{ BrokeredCandidateResolver }

func TestBSERuntimeProfileSnapshotAndAgreement(t *testing.T) {
	h := newRuntimeHost(t)
	o, b := runtimeBSEFixture(t)
	connector, err := NewBrokeredClientConnector(BrokeredClientConnectorConfig{
		LocalPeer: h.ID(), IdentityPrivate: h.Peerstore().PrivKey(h.ID()), LocalAWGKeyEpoch: 1,
		SignedDescriptor: func() []byte { return nil }, Generation: func() *transportgen.Generation { return nil },
		Provider: &unusedBSEProvider{}, Bindings: BindingResolver{Registry: awgbinding.NewRegistry()},
		Installer:   SessionInstallerFunc(func(context.Context, InstallRequest) (io.Closer, error) { return nil, ErrInvalidConfig }),
		Obfuscation: o, BSE: b,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := ExitServerConfig{Host: h, LocalPeer: h.ID(), PrivateKey: awg.Key{1}, Transports: &fakeTransportLifecycle{},
		Bindings:   BindingResolver{Directory: &bindingDirectory{}, Registry: awgbinding.NewRegistry()},
		Authorizer: icesignal.AuthorizerFunc(func(context.Context, peer.ID, icesession.SessionPurpose) error { return nil }),
		WANName:    "test-wan", TUNAddresses: []netip.Prefix{netip.MustParsePrefix("10.17.0.1/24")}, IPv4Pool: netip.MustParsePrefix("10.17.0.0/24"),
		Obfuscation: o, BSE: b, M12Enabled: true}
	stop := errors.New("stop before platform allocation")
	_, err = newExitServer(context.Background(), c, func(_ context.Context, got ExitServerConfig) (exitServerPlane, error) {
		if got.BSE == b || got.BSE.Domain != b.Domain {
			t.Fatal("mutable profile or duplicated budget")
		}
		clientHash, e := (awg.Config{Obfuscation: connector.config.Obfuscation, BSE: connector.config.BSE}).ProfileHash()
		if e != nil {
			t.Fatal(e)
		}
		exitHash, e := (awg.Config{Obfuscation: got.Obfuscation, BSE: got.BSE}).ProfileHash()
		if e != nil || exitHash != clientHash {
			t.Fatal("client/Exit profile disagreement", e)
		}
		legacy, e := awg.ObfuscationProfileHash(o)
		if e != nil || legacy == exitHash {
			t.Fatal("required profile aliases legacy", e)
		}
		b.OuterMTU = 1
		if got.BSE.OuterMTU != 1400 || connector.config.BSE.OuterMTU != 1400 {
			t.Fatal("caller mutated runtime profile")
		}
		return nil, stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

func TestBSERuntimeRejectsMissingAgreementAndInvalidProfile(t *testing.T) {
	o, b := runtimeBSEFixture(t)
	called := false
	_, err := newExitServer(context.Background(), ExitServerConfig{Obfuscation: o, BSE: b}, func(context.Context, ExitServerConfig) (exitServerPlane, error) { called = true; return nil, nil })
	if !errors.Is(err, ErrInvalidConfig) || called {
		t.Fatal("BSE entered legacy Exit path", err)
	}
	b.Domain = nil
	if _, err := NewBrokeredClientConnector(BrokeredClientConnectorConfig{Obfuscation: o, BSE: b}); !errors.Is(err, awg.ErrInvalidConfig) {
		t.Fatal("missing budget", err)
	}
	if _, err := NewClientDataPlane(ClientDataPlaneConfig{Obfuscation: o, BSE: b}); !errors.Is(err, awg.ErrInvalidConfig) {
		t.Fatal("invalid plane profile", err)
	}
}
