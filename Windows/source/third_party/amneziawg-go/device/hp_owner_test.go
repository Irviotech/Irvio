// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"testing"
)

func TestUpstreamHPOwnership(t *testing.T) {
	tun := tuntest.NewChannelTUN()
	<-tun.TUN().Events()
	d := NewDevice(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, ""))
	defer d.Close()
	d.headerProtection.Lock()
	d.headerProtection.key = HeaderCipherKey{1}
	d.headerProtection.Unlock()
	aKey, bKey, cKey := NoisePublicKey{1}, NoisePublicKey{2}, NoisePublicKey{3}
	a, err := d.NewPeer(aKey)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.NewPeer(bKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.NewPeer(cKey); err != nil {
		t.Fatal(err)
	}
	hp := HeaderCipherKey{9}
	if err := d.ConfigureUpstreamHP(aKey, hp); err != nil {
		t.Fatal(err)
	}
	snapshot := a.upstreamHP.Load()
	var update ipcSetDevice
	update.fromDevice(d)
	update.headerProtectionKey = HeaderCipherKey{4}
	if err := update.mergeWithDevice(d); err != ErrUpstreamHP {
		t.Fatal("default HP replacement not fenced", err)
	}
	if !snapshot.allows(a) || snapshot.allows(b) {
		t.Fatal("ownership mismatch")
	}
	if fmt.Sprintf("%#v", snapshot) != "upstream HP [redacted]" {
		t.Fatal("secret formatting")
	}
	if err := d.ConfigureUpstreamHP(aKey, hp); err != nil || a.upstreamHP.Load() != snapshot {
		t.Fatal("idempotence")
	}
	if err := d.ConfigureUpstreamHP(bKey, HeaderCipherKey{8}); err == nil {
		t.Fatal("second distinct profile accepted")
	}
	if err := d.ConfigureUpstreamHP(bKey, hp); err != nil {
		t.Fatal("staged key rejected", err)
	}
	if err := d.ConfigureUpstreamHP(cKey, hp); err == nil {
		t.Fatal("unbounded owners")
	}
	d.RemovePeer(aKey)
	if snapshot.allows(a) || !b.upstreamHP.Load().allows(b) {
		t.Fatal("retirement affected wrong owner")
	}
	a2, err := d.NewPeer(aKey)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.allows(a2) {
		t.Fatal("recreated peer inherited authority")
	}
	if err := d.ConfigureUpstreamHP(aKey, HeaderCipherKey{7}); err == nil {
		t.Fatal("remaining old owner ignored")
	}
	d.RemovePeer(bKey)
	if err := d.ConfigureUpstreamHP(aKey, HeaderCipherKey{7}); err != nil {
		t.Fatal(err)
	}
	a2.isRunning.Store(true)
	if err := d.ConfigureUpstreamHP(aKey, HeaderCipherKey{7}); err == nil {
		t.Fatal("live configuration accepted")
	}
	a2.isRunning.Store(false)
	d.RemoveAllPeers()
	if a2.upstreamHP.Load().allows(a2) {
		t.Fatal("RemoveAllPeers retained authority")
	}
	if d.headerProtection.key != (HeaderCipherKey{1}) {
		t.Fatal("default HP mutated")
	}
}
