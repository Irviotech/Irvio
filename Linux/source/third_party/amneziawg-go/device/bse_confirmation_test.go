// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func TestBSETransportConfirmationFence(t *testing.T) {
	bind := &handshakeBudgetBind{Bind: conn.NewDefaultBind(), sent: make(chan byte, 8)}
	a, _ := bind.ParseEndpoint("127.0.0.1:4000")
	other, _ := bind.ParseEndpoint("127.0.0.1:4001")
	d := &Device{log: NewLogger(LogLevelSilent, "")}
	d.net.bind = bind
	d.state.state.Store(uint32(deviceStateUp))
	p := &Peer{device: d}
	p.isRunning.Store(true)
	p.SetEndpointFromPacket(a)
	local, _ := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	caps, _ := bse.NewKeyCapabilities(local)
	key := &Keypair{created: time.Now(), bseCaps: caps, bseNoisePath: bseNoisePath{a.DstToString(), p.endpoint.bseEpoch}}
	p.keypairs.current = key
	send := func(isCaps bool) error {
		p.keypairs.RLock()
		defer p.keypairs.RUnlock()
		key.bseReceiveMu.RLock()
		defer key.bseReceiveMu.RUnlock()
		return p.sendBSEBuffers(key, [][]byte{{42}}, nil, isCaps, nil)
	}
	if p.autonomousBSEAllowedLocked(key) || p.capsBSEPathReady(key) {
		t.Fatal("responder allowed before confirmation")
	}
	if err := send(true); err == nil {
		t.Fatal("unconfirmed responder CAPS submitted")
	}
	p.confirmBSEReceived(key, other)
	if key.bsePathConfirmed.Load() {
		t.Fatal("wrong source confirmed")
	}
	p.confirmBSEReceived(key, a)
	if !p.autonomousBSEAllowedLocked(key) || !p.capsBSEPathReady(key) {
		t.Fatal("authenticated transport did not confirm")
	}
	if err := send(true); err != nil {
		t.Fatal(err)
	}
	p.SetEndpointFromPacket(other)
	if p.autonomousBSEAllowedLocked(key) || p.capsBSEPathReady(key) {
		t.Fatal("roaming retained confirmation")
	}
	if err := send(true); err == nil {
		t.Fatal("queued CAPS crossed roaming fence")
	}
	if err := send(false); err != nil {
		t.Fatal("ordinary transport rejected", err)
	}
	p.SetEndpointFromPacket(a)
	p.confirmBSEReceived(key, a)
	if p.autonomousBSEAllowedLocked(key) {
		t.Fatal("old address reused stale witness")
	}
	nextCaps, _ := bse.NewKeyCapabilities(local)
	key = &Keypair{created: time.Now(), bseCaps: nextCaps, isInitiator: true, bseNoisePath: bseNoisePath{a.DstToString(), p.endpoint.bseEpoch}}
	p.keypairs.current = key
	if p.autonomousBSEAllowedLocked(key) || !p.capsBSEPathReady(key) {
		t.Fatal("initial initiator exception incorrect")
	}
	p.endpoint.clearSrcOnTx = true
	if err := send(true); err != nil {
		t.Fatal(err)
	}
	if !p.autonomousBSEAllowedLocked(key) || p.endpoint.clearSrcOnTx {
		t.Fatal("successful transport did not confirm/clear source")
	}
	p.keypairs.current = nil
	if p.autonomousBSEAllowedLocked(key) || p.capsBSEPathReady(key) {
		t.Fatal("retired generation allowed")
	}
	if got := len(bind.sent); got != 3 {
		t.Fatalf("unexpected Bind sends: %d", got)
	}
}
