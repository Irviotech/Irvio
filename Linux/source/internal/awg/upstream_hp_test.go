// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"context"
	"fmt"
	"github.com/Irviodotnet/Irvio/internal/icesession"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestBSEUpstreamAdapterRotation(t *testing.T) {
	for _, staged := range []bool{false, true} {
		t.Run(fmt.Sprint(staged), func(t *testing.T) {
			outer := netip.MustParseAddr("127.0.0.1")
			pair := newAWGTestPairWithProfile(t, newDataMux(t, outer, false), newDataMux(t, outer, false), outer, outer, "10.91.0.1", "10.91.0.2", icesession.NetworkUDP4, hpFixture(), bseProfileFixture(t, false))
			if err := pair.a.RemovePeer(pair.publicB); err != nil {
				t.Fatal(err)
			}
			if err := pair.a.device.IpcSet("header_protection_key=" + strings.Repeat("99", 32) + "\n"); err != nil {
				t.Fatal(err)
			}
			hp := hpFixture().HeaderProtection
			cfg := PeerConfig{BSEOuterMTU: 220, RemotePeer: pair.peerB, PublicKey: pair.publicB, Endpoint: pair.pathB, AllowedIPs: []netip.Prefix{netip.PrefixFrom(pair.innerB, 32)}}
			bad := cfg
			bad.Endpoint.Address = netip.AddrPort{}
			pair.a.mu.Lock()
			err := pair.a.installPeer(bad, hp)
			pair.a.mu.Unlock()
			if err == nil || pair.a.device.LookupPeer(device.NoisePublicKey(pair.publicB)) != nil {
				t.Fatal("failed installation was not rolled back")
			}
			if err := pair.a.AddUpstreamPeer(cfg, hp); err != nil {
				t.Fatal(err)
			}
			pair.establishHandshake(t)
			pair.sendBothDirections(t)
			private, public := testAWGKeyPair(t, 77)
			if staged {
				err = pair.a.StagePeerKeyRotation(pair.publicB, public, pair.peerB)
			} else {
				err = pair.a.ReplacePeerKey(pair.publicB, public, pair.peerB)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = pair.b.UpdatePrivateKey(private); err != nil {
				t.Fatal(err)
			}
			if err = pair.a.TriggerHandshake(public); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err = pair.a.WaitHandshakeActive(ctx, public); err != nil {
				t.Fatal(err)
			}
			if staged {
				if err = pair.a.FinalizePeerKeyRotation(pair.publicB, public, pair.peerB); err != nil {
					t.Fatal(err)
				}
			}
			pair.sendBothDirections(t)
			if pair.a.peers[public].upstreamHP != hp {
				t.Fatal("rotation lost HP")
			}
			if pair.a.peers[public].bseOuterMTU != 220 {
				t.Fatal("rotation lost session ceiling")
			}
		})
	}
}
