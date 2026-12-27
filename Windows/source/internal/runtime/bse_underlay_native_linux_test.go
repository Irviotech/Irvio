// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/Irviodotnet/Irvio/internal/iceconnect"
	"github.com/Irviodotnet/Irvio/internal/icesession"
	"github.com/Irviodotnet/Irvio/internal/networkstate"
	"github.com/Irviodotnet/Irvio/internal/socketmux"
	"github.com/Irviodotnet/Irvio/internal/transportgen"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/pion/ice/v4"
	"github.com/vishvananda/netlink"
	"golang.org/x/crypto/curve25519"
)

func TestBSEUnderlayNativeMTU(t *testing.T) {
	if os.Getenv("IRVIO_BSE_NATIVE_MTU") != "1" {
		t.Skip("isolated disposable netns required")
	}
	self, e1 := os.Readlink("/proc/self/ns/net")
	init, e2 := os.Readlink("/proc/1/ns/net")
	if e1 != nil || e2 != nil || self == init {
		t.Fatal("refusing initial network namespace")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 2 {
		t.Fatal("unexpected lab interfaces", err)
	}
	for _, iface := range interfaces {
		if iface.Name != "lo" && iface.Name != "bse-mtu0" {
			t.Fatal("unexpected lab interface")
		}
	}
	link, err := netlink.LinkByName("bse-mtu0")
	if err != nil || link.Type() != "dummy" || link.Attrs().MTU != 1500 {
		t.Fatal("invalid lab link", err)
	}
	monitor, err := networkstate.NewMonitor(networkstate.Config{Debounce: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer monitor.Close()
	builder, err := transportgen.NewBuilder(transportgen.DefaultConfig(transportgen.PreferredBindPlanner{}))
	if err != nil {
		t.Fatal(err)
	}
	o, p := runtimeBSEFixture(t)
	config := awg.Config{Obfuscation: o, BSE: p}
	var previous networkstate.Generation
	check := func(want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			state := monitor.Current()
			if state.Generation > previous {
				g, err := builder.Build(context.Background(), state)
				if err != nil {
					t.Fatal(err)
				}
				resolved, err := limitBSEToGeneration(config, g)
				if err == nil {
					t.Run(fmt.Sprintf("encrypted-generation-%d", state.Generation), func(t *testing.T) {
						nativeMTUExchange(t, builder, state, g, resolved)
					})
				}
				closeErr := g.Close()
				if err != nil || closeErr != nil {
					t.Fatal(err, closeErr)
				}
				if resolved.BSE.OuterMTU != want {
					t.Fatalf("generation=%d ceiling=%d want=%d", state.Generation, resolved.BSE.OuterMTU, want)
				}
				if p.OuterMTU != 1400 || resolved.BSE.Domain != p.Domain {
					t.Fatal("profile/budget mutated")
				}
				t.Logf("NATIVE_MTU generation=%d ceiling=%d", state.Generation, want)
				previous = state.Generation
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("no generation advance for ceiling %d", want)
			}
			select {
			case err := <-monitor.Errors():
				t.Fatal(err)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	check(1400)
	if err := netlink.LinkSetMTU(link, 1200); err != nil {
		t.Fatal(err)
	}
	check(1200)
	route := netlink.Route{LinkIndex: link.Attrs().Index, Gw: net.ParseIP("198.18.45.1"), Table: 254, MTU: 1100}
	if err := netlink.RouteReplace(&route); err != nil {
		t.Fatal(err)
	}
	check(1100)
	route.MTU = 1400
	if err := netlink.RouteReplace(&route); err != nil {
		t.Fatal(err)
	}
	check(1200)
	if err := netlink.LinkSetMTU(link, 1500); err != nil {
		t.Fatal(err)
	}
	check(1400)
}

func nativeMTUExchange(t *testing.T, builder *transportgen.Builder, state networkstate.State, a *transportgen.Generation, config awg.Config) {
	t.Helper()
	b, err := builder.Build(context.Background(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	gens := []*transportgen.Generation{a, b}
	ids := []peer.ID{"mtu-a", "mtu-b"}
	inners := []netip.Addr{netip.MustParseAddr("10.90.45.1"), netip.MustParseAddr("10.90.45.2")}
	var private, public [2]awg.Key
	var endpoints [2]awg.SelectedEndpoint
	for i, g := range gens {
		if _, err := rand.Read(private[i][:]); err != nil {
			t.Fatal(err)
		}
		pub, err := curve25519.X25519(private[i][:], curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		copy(public[i][:], pub)
		address, ok := g.Mux().LocalAddr(socketmux.IPv4)
		if !ok {
			t.Fatal("missing native endpoint")
		}
		endpoints[i] = awg.SelectedEndpoint{NetworkGeneration: g.ID(), SessionGeneration: 1, RemotePeer: ids[i], Address: address, Candidate: iceconnect.CandidateSnapshot{Type: ice.CandidateTypeHost, Network: icesession.NetworkUDP4, Address: address.Addr(), Port: address.Port(), Component: 1}}
	}
	channels := []*tuntest.ChannelTUN{tuntest.NewChannelTUN(), tuntest.NewChannelTUN()}
	var transports [2]*awg.Transport
	for i, g := range gens {
		c := config
		c.Mux, c.NetworkGeneration, c.TUN, c.PrivateKey = g.Mux(), g.ID(), channels[i].TUN(), private[i]
		c.Peers = []awg.PeerConfig{{RemotePeer: ids[1-i], PublicKey: public[1-i], Endpoint: endpoints[1-i], AllowedIPs: []netip.Prefix{netip.PrefixFrom(inners[1-i], 32)}}}
		transports[i], err = awg.NewTransport(c)
		if err != nil {
			t.Fatal(err)
		}
		defer transports[i].Close()
	}
	if err := transports[0].TriggerHandshake(public[1]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i, tr := range transports {
		if _, err := tr.WaitHandshake(ctx, public[1-i]); err != nil {
			t.Fatal(err)
		}
	}
	// Allow the zero-initialized shared ledger to refill before the MTU delivery probe.
	time.Sleep(50 * time.Millisecond)
	for n := 0; n < 10; n++ {
		for i := range channels {
			packet := make([]byte, 1420)
			packet[0], packet[8], packet[9] = 0x45, 64, 17
			binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
			copy(packet[12:16], inners[i].AsSlice())
			copy(packet[16:20], inners[1-i].AsSlice())
			packet[len(packet)-1] = byte(n)
			select {
			case channels[i].Outbound <- packet:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			select {
			case got := <-channels[1-i].Inbound:
				if !bytes.Equal(packet, got) {
					t.Fatal("decrypted packet mismatch")
				}
			case <-ctx.Done():
				t.Fatal("encrypted delivery", ctx.Err())
			}
		}
	}
	t.Logf("ENCRYPTED_MTU generation=%d ceiling=%d delivered=20 inner_bytes=1420", a.ID(), config.BSE.OuterMTU)
}
