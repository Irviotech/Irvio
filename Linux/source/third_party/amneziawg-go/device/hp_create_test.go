// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"testing"
)

func TestUpstreamHPAtomicCreation(t *testing.T) {
	tun := tuntest.NewChannelTUN()
	<-tun.TUN().Events()
	d := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
	defer d.Close()
	d.headerProtection.key = HeaderCipherKey{1}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	first, second, third := NoisePublicKey{1}, NoisePublicKey{2}, NoisePublicKey{3}
	hp := HeaderCipherKey{9}
	p, err := d.NewPeerWithUpstreamHP(first, hp)
	if err != nil {
		t.Fatal(err)
	}
	if d.LookupPeer(first) != p || !p.upstreamHP.Load().allows(p) || p.isRunning.Load() {
		t.Fatal("publication or start ordering")
	}
	p.Start()
	if !p.isRunning.Load() || !p.upstreamHP.Load().allows(p) {
		t.Fatal("profile lost at start")
	}
	if _, err := d.NewPeerWithUpstreamHP(first, hp); err == nil {
		t.Fatal("duplicate creation accepted")
	}
	for _, bad := range []HeaderCipherKey{{}, {8}} {
		if _, err := d.NewPeerWithUpstreamHP(second, bad); err == nil {
			t.Fatal("invalid profile accepted")
		}
		if d.LookupPeer(second) != nil {
			t.Fatal("failed creation published peer")
		}
	}
	staged, err := d.NewPeerWithUpstreamHP(second, hp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.NewPeerWithUpstreamHP(third, hp); err == nil || d.LookupPeer(third) != nil {
		t.Fatal("owner limit bypassed")
	}
	d.RemovePeer(first)
	if p.upstreamHP.Load().allows(p) || !staged.upstreamHP.Load().allows(staged) {
		t.Fatal("wrong owner retired")
	}
	replacement, err := d.NewPeerWithUpstreamHP(third, hp)
	if err != nil || !replacement.upstreamHP.Load().allows(replacement) {
		t.Fatal("retired slot not reusable", err)
	}
}
