// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func coverReceiveFixture(t *testing.T) (*Peer, *Keypair) {
	t.Helper()
	p, body := bseLifecyclePeer(t)
	binary.BigEndian.PutUint16(body[30:], 1000)
	local, err := bse.ParseCapabilities(body)
	if err != nil {
		t.Fatal(err)
	}
	cat, _ := local.Catalog()
	policy, err := bse.NewCoverPolicy(cat, 500, []bse.CoverProfileLimit{{ID: 7, MaxDurationMS: 400}}, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	p.keypairs.bseLocal, p.keypairs.bseCoverPolicy = local, policy
	p.device.allowedips.Insert(netip.MustParsePrefix("10.0.0.1/32"), p)
	return p, deriveBSEKey(t, p, true)
}

func coverRecord(id, duration uint16) bse.Record {
	body := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(body[2:], id)
	binary.BigEndian.PutUint16(body[4:], duration)
	return bse.Record{Type: bse.Control, Body: body}
}

func TestBSEReceiveCoverHintCounterAndUsefulData(t *testing.T) {
	p, key := coverReceiveFixture(t)
	now := time.Now()
	wire := receiveWire(t, coverRecord(7, 300), bse.Record{Type: bse.FullIP, Body: receiveIP(false, 1)})
	out, err := p.receiveBSE(key, *key.bseReceive, wire, now, 10)
	if err != nil || len(out) != 1 {
		t.Fatal(len(out), err)
	}
	hint, ok := key.bseCaps.TakeHint(now)
	if !ok || hint.ProfileID != 7 || !hint.ExpiresAt.Equal(now.Add(300*time.Millisecond)) {
		t.Fatal(hint, ok)
	}
	for _, counter := range []uint64{9, 10} {
		out, err = p.receiveBSE(key, *key.bseReceive, wire, now.Add(200*time.Millisecond), counter)
		if err != nil || len(out) != 1 {
			t.Fatal("hint reorder dropped useful IP", err)
		}
		if _, ok := key.bseCaps.TakeHint(now.Add(200 * time.Millisecond)); ok {
			t.Fatal("counter was not propagated")
		}
	}
}

func TestBSEReceiveCoverHintValidationBoundary(t *testing.T) {
	for _, what := range []string{"bad trailing flags", "bad duration", "unknown alias", "old key", "unconfirmed"} {
		t.Run(what, func(t *testing.T) {
			p, key := coverReceiveFixture(t)
			now := time.Now()
			hint := coverRecord(7, 300)
			switch what {
			case "bad duration":
				hint = coverRecord(7, 401)
			case "unknown alias":
				hint = coverRecord(8, 100)
			case "old key":
				deriveBSEKey(t, p, true)
			case "unconfirmed":
				key.bseCaps.Activate(false)
			}
			wire := receiveWire(t, hint, bse.Record{Type: bse.FullIP, Body: receiveIP(false, 1)})
			if what == "bad trailing flags" {
				wire[17] = 1
			}
			out, err := p.receiveBSE(key, *key.bseReceive, wire, now, 1)
			if what == "bad trailing flags" {
				if err == nil || len(out) != 0 {
					t.Fatal("malformed envelope effects")
				}
			} else if err != nil || len(out) != 1 {
				t.Fatal("ignored hint damaged IP", err)
			}
			if _, ok := key.bseCaps.TakeHint(now); ok {
				t.Fatal("invalid hint committed")
			}
		})
	}
}
