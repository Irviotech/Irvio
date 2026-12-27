// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/icesession"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

func TestBSEPeerCeilingStartupAndRotation(t *testing.T) {
	for _, staged := range []bool{false, true} {
		outer := netip.MustParseAddr("127.0.0.1")
		pair := newAWGTestPairWithProfile(t, newDataMux(t, outer, false), newDataMux(t, outer, false), outer, outer, "10.92.0.1", "10.92.0.2", icesession.NetworkUDP4, hpFixture(), bseProfileFixture(t, false), 220)
		pair.establishHandshake(t)
		pair.sendBothDirections(t)
		private, public := testAWGKeyPair(t, 79)
		var err error
		if staged {
			err = pair.a.StagePeerKeyRotation(pair.publicB, public, pair.peerB)
		} else {
			err = pair.a.ReplacePeerKey(pair.publicB, public, pair.peerB)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := pair.b.UpdatePrivateKey(private); err != nil {
			t.Fatal(err)
		}
		if err := pair.a.TriggerHandshake(public); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := pair.a.WaitHandshakeActive(ctx, public); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		if staged {
			if err := pair.a.FinalizePeerKeyRotation(pair.publicB, public, pair.peerB); err != nil {
				t.Fatal(err)
			}
		}
		if pair.a.peers[public].bseOuterMTU != 220 {
			t.Fatal("ceiling lost in rotation")
		}
		packet := make([]byte, 200)
		copy(packet, innerPacket(pair.innerA, pair.innerB, 5))
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		sendInner(t, pair.tunA, pair.tunB, packet)
		pair.sendBothDirections(t)
		badKey, badPublic := testAWGKeyPair(t, 91)
		_ = badKey
		bad := PeerConfig{BSEOuterMTU: 80, RemotePeer: testPeerID(t), PublicKey: badPublic, Endpoint: pair.pathB, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.93.0.2/32")}}
		bad.Endpoint.RemotePeer = bad.RemotePeer
		if err := pair.a.AddPeer(bad); err == nil {
			t.Fatal("unusable ceiling accepted")
		}
		if pair.a.device.LookupPeer(device.NoisePublicKey(badPublic)) != nil {
			t.Fatal("failed ceiling leaked peer")
		}
	}
}
