// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func bseLifecyclePeer(t *testing.T) (*Peer, []byte) {
	t.Helper()
	body := make([]byte, 32)
	body[0], body[3], body[5], body[7], body[9] = 1, 1, 1, 1, 22
	body[10], body[29], body[31] = 7, 1, 1
	local, err := bse.ParseCapabilities(body)
	if err != nil {
		t.Fatal(err)
	}
	p := &Peer{device: &Device{}}
	t.Cleanup(p.device.closeBSEReceiver)
	p.device.indexTable.Init()
	p.keypairs.bseLocal = local
	p.keypairs.bseOuterLimit = 1500
	p.device.paddings.transport.Store(12)
	return p, body
}

func deriveBSEKey(t *testing.T, p *Peer, initiator bool) *Keypair {
	t.Helper()
	p.handshake.state = handshakeResponseCreated
	if initiator {
		p.handshake.state = handshakeResponseConsumed
	}
	if err := p.BeginSymmetricSession(); err != nil {
		t.Fatal(err)
	}
	if initiator {
		return p.keypairs.Current()
	}
	return p.keypairs.next.Load()
}

func TestBSEKeypairResponderConfirmation(t *testing.T) {
	p, body := bseLifecyclePeer(t)
	key := deriveBSEKey(t, p, false)
	if _, ok := key.bseCaps.Local(); !ok {
		t.Fatal("decoder missing before confirmation")
	}
	if _, ok := p.claimBSECaps(key); ok {
		t.Fatal("unconfirmed responder announcement")
	}
	if p.acceptBSECaps(key, body) != bse.CapsIgnored {
		t.Fatal("unconfirmed caps accepted")
	}
	if !p.ReceivedWithKeypair(key) {
		t.Fatal("key was not promoted")
	}
	if _, ok := p.claimBSECaps(key); !ok {
		t.Fatal("first service request missing")
	}
	if _, ok := p.claimBSECaps(key); ok {
		t.Fatal("duplicate first request")
	}
	if p.acceptBSECaps(key, body) != bse.CapsAccepted {
		t.Fatal("confirmed caps rejected")
	}
	if p.ReceivedWithKeypair(key) {
		t.Fatal("duplicate promotion")
	}
}

func TestBSEKeypairRekeyAndRetirement(t *testing.T) {
	for _, initiator := range []bool{false, true} {
		p, body := bseLifecyclePeer(t)
		old := deriveBSEKey(t, p, true)
		if _, ok := p.claimBSECaps(old); !ok {
			t.Fatal("initiator transport readiness")
		}
		if p.acceptBSECaps(old, body) != bse.CapsAccepted {
			t.Fatal("initial snapshot")
		}
		next := deriveBSEKey(t, p, initiator)
		if !initiator {
			if p.acceptBSECaps(old, body) != bse.CapsRepeated {
				t.Fatal("pending responder displaced current")
			}
			if !p.ReceivedWithKeypair(next) {
				t.Fatal("responder promotion")
			}
		}
		if p.acceptBSECaps(old, body) != bse.CapsIgnored {
			t.Fatal("stale generation admission")
		}
		if _, ok := old.bseCaps.Local(); !ok {
			t.Fatal("old decoder retired too early")
		}
		if _, ok := next.bseCaps.Remote(); ok {
			t.Fatal("remote snapshot crossed rekey")
		}
		if _, ok := p.claimBSECaps(next); !ok {
			t.Fatal("new first request missing")
		}
		if p.acceptBSECaps(next, body) != bse.CapsAccepted {
			t.Fatal("new snapshot rejected")
		}
		deriveBSEKey(t, p, true)
		if _, ok := old.bseCaps.Local(); ok {
			t.Fatal("retired key retained permission")
		}
	}
}

func TestBSEKeypairLegacyUnchanged(t *testing.T) {
	p := &Peer{device: &Device{}}
	key := deriveBSEKey(t, p, true)
	if key.bseCaps != nil {
		t.Fatal("legacy allocated BSE state")
	}
	if _, ok := p.claimBSECaps(key); ok {
		t.Fatal("legacy caps announcement")
	}
}
