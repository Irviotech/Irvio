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
)

func TestBSEReceiveDiagnostics(t *testing.T) {
	p, key, ctx, caps := receiveFixture(t)
	now := time.Now()
	input := func(records ...bse.Record) {
		t.Helper()
		if _, err := p.receiveBSE(key, ctx, receiveWire(t, records...), now, 1); err != nil {
			t.Fatal(err)
		}
	}
	input()
	input(bse.Record{Type: bse.RxCaps, Body: caps})
	accepted := p.device.BSEStats().LastAcceptedCaps
	parsed, err := bse.ParseCapabilities(caps)
	if err != nil {
		t.Fatal(err)
	}
	catalog, present := parsed.Catalog()
	if accepted != (BSEAcceptedCaps{Accepted: true, PeerGeneration: ctx.peerID, KeyGeneration: ctx.generation, CatalogPresent: present, Catalog: catalog}) {
		t.Fatal("accepted catalog/generation missing", accepted)
	}
	input(bse.Record{Type: bse.RxCaps, Body: caps})
	input(bse.Record{Type: bse.RxCaps, Body: []byte{1, 0, 0, 0}})
	input(bse.Record{Type: bse.RxCaps, Body: []byte{0}})
	input(bse.Record{Type: 0xff}, bse.Record{Type: bse.FullIP, Body: receiveIP(false, 1)},
		bse.Record{Type: bse.FullIP, Body: receiveIP(false, 2)}, bse.Record{Type: bse.FullIP, Body: []byte{0}})
	ip := receiveIP(false, 1)
	input(bse.Record{Type: bse.Fragment, Body: receiveFragment(7, 0, len(ip), ip)})
	input(bse.Record{Type: bse.Control, Body: []byte{1, 0, 0, 0, 0, 0, 0, 0}})
	if _, err := p.receiveBSE(key, ctx, []byte{0}, now, 0); err == nil {
		t.Fatal("malformed accepted")
	}
	want := BSEReceiveStats{Containers: 8, DummyContainers: 1, ParserErrors: 1,
		ControlLocalDenied: 1,
		FullIPRecords:      3, FragmentRecords: 1, ControlRecords: 1, RXCapsRecords: 4, OptionalRecords: 1,
		ReassemblyErrors: 1, InvalidIPPackets: 1, DisallowedSourcePackets: 1,
		CapsAccepted: 1, CapsRepeated: 1, CapsConflict: 1, CapsIgnored: 1, ControlRejected: 1}
	if got := p.device.BSEStats().Receive; got != want {
		t.Fatalf("got %+v; want %+v", got, want)
	}
	if p.device.BSEStats().LastAcceptedCaps != accepted {
		t.Fatal("conflict replaced accepted catalog observation")
	}
}
