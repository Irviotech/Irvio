// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func TestBSENoisePathEpoch(t *testing.T) {
	bind := conn.NewDefaultBind()
	a, _ := bind.ParseEndpoint("127.0.0.1:4000")
	same, _ := bind.ParseEndpoint("127.0.0.1:4000")
	b, _ := bind.ParseEndpoint("127.0.0.1:4001")
	p := &Peer{}
	p.SetEndpointFromPacket(a)
	msg := MessageInitiation{Sender: 7}
	tag := noisePathTag(&msg)
	p.handshake.state = handshakeInitiationConsumed
	p.handshake.bseNoiseTag = tag
	p.bindBSENoisePath(tag, a, p.endpoint.bseEpoch)
	key := &Keypair{bseNoisePath: p.handshake.bseNoisePath}
	if !p.noisePathMatchesLocked(key) {
		t.Fatal("noise path not bound")
	}
	p.SetEndpointFromPacket(same)
	if !p.noisePathMatchesLocked(key) {
		t.Fatal("same address changed epoch")
	}
	p.SetEndpointFromPacket(b)
	if p.noisePathMatchesLocked(key) {
		t.Fatal("roaming retained witness")
	}
	p.SetEndpointFromPacket(a)
	if p.noisePathMatchesLocked(key) {
		t.Fatal("return to old address reused witness")
	}
	p.handshake.bseNoiseTag = [32]byte{9}
	p.handshake.bseNoisePath = bseNoisePath{}
	p.bindBSENoisePath(tag, a, p.endpoint.bseEpoch)
	if p.handshake.bseNoisePath.epoch != 0 {
		t.Fatal("stale Noise transaction bound")
	}
	p.handshake.bseNoiseTag = tag
	p.bindBSENoisePath(tag, b, p.endpoint.bseEpoch)
	if p.handshake.bseNoisePath.epoch != 0 {
		t.Fatal("wrong endpoint bound")
	}
	p.bindBSENoisePath(tag, a, key.bseNoisePath.epoch)
	if p.handshake.bseNoisePath.epoch != 0 {
		t.Fatal("stale endpoint epoch bound")
	}
	p.bindBSENoisePath(tag, a, p.endpoint.bseEpoch)
	if p.handshake.bseNoisePath.epoch == 0 {
		t.Fatal("fresh witness missing")
	}
	p.handshake.Clear()
	if p.handshake.bseNoiseTag != ([32]byte{}) || p.handshake.bseNoisePath.epoch != 0 {
		t.Fatal("clear retained witness")
	}
	p.endpoint.bseEpoch = ^uint64(0)
	p.SetEndpointFromPacket(b)
	if !p.endpoint.bseEpochExhausted {
		t.Fatal("epoch wrapped")
	}
}

func TestBSENoiseTagIncludesCompleteMessage(t *testing.T) {
	a := MessageResponse{Sender: 7, Receiver: 8}
	b := a
	b.MAC2[0] = 1
	if noisePathTag(&a) == noisePathTag(&b) {
		t.Fatal("transaction fingerprint ignored message change")
	}
	if noisePathTag("invalid") != ([32]byte{}) {
		t.Fatal("unsupported message accepted")
	}
}
