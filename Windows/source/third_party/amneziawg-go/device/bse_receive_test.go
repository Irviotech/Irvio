// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func receiveFixture(t *testing.T) (*Peer, *Keypair, bseReceiveContext, []byte) {
	t.Helper()
	p, caps := bseLifecyclePeer(t)
	key := deriveBSEKey(t, p, true)
	p.device.allowedips.Insert(netip.MustParsePrefix("10.0.0.1/32"), p)
	p.device.allowedips.Insert(netip.MustParsePrefix("fd00::1/128"), p)
	return p, key, *key.bseReceive, caps
}

func receiveIP(ipv6 bool, suffix byte) []byte {
	if ipv6 {
		p := make([]byte, 48)
		p[0], p[5], p[8], p[23] = 0x60, 8, 0xfd, suffix
		return p
	}
	p := make([]byte, 28)
	p[0], p[3], p[12], p[15] = 0x45, 28, 10, suffix
	return p
}

func receiveWire(t *testing.T, records ...bse.Record) []byte {
	t.Helper()
	wire, err := bse.Encode(records, nil)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func receiveFragment(id uint64, offset, total int, data []byte) []byte {
	b := make([]byte, 12+len(data))
	binary.BigEndian.PutUint64(b, id)
	binary.BigEndian.PutUint16(b[8:], uint16(offset))
	binary.BigEndian.PutUint16(b[10:], uint16(total))
	copy(b[12:], data)
	return b
}

func TestBSEReceiveEverySourceAndOwnership(t *testing.T) {
	p, key, ctx, _ := receiveFixture(t)
	v4, v6 := receiveIP(false, 1), receiveIP(true, 1)
	wire := receiveWire(t, bse.Record{Type: bse.FullIP, Body: v4}, bse.Record{Type: bse.FullIP, Body: receiveIP(false, 2)}, bse.Record{Type: bse.FullIP, Body: v6})
	out, err := p.receiveBSE(key, ctx, wire, time.Now(), 0)
	if err != nil || len(out) != 2 {
		t.Fatal("source admission", len(out), err)
	}
	clear(wire)
	if !bytes.Equal(out[0][MessageTransportOffsetContent:], v4) || !bytes.Equal(out[1][MessageTransportOffsetContent:], v6) {
		t.Fatal("TUN ownership or IP changed")
	}
}

func TestBSEReceiveMalformedTailHasNoEffects(t *testing.T) {
	p, key, ctx, caps := receiveFixture(t)
	ip := receiveIP(false, 1)
	wire := receiveWire(t, bse.Record{Type: bse.FullIP, Body: ip}, bse.Record{Type: bse.Fragment, Body: receiveFragment(1, 0, len(ip), ip[:10])}, bse.Record{Type: bse.RxCaps, Body: caps}, bse.Record{Type: 0xfe})
	wire[len(wire)-4] = 0x7e
	if out, err := p.receiveBSE(key, ctx, wire, time.Now(), 0); err == nil || len(out) != 0 {
		t.Fatal("malformed critical tail accepted")
	}
	if n, _ := ctx.reassembly.Usage(); n != 0 {
		t.Fatal("partial fragment effects")
	}
	if _, ok := key.bseCaps.Remote(); ok {
		t.Fatal("partial caps effects")
	}
}

func TestBSEReceiveFragmentsCheckSource(t *testing.T) {
	for _, suffix := range []byte{1, 2} {
		p, key, ctx, _ := receiveFixture(t)
		ip := receiveIP(false, suffix)
		for i, part := range [][]byte{receiveFragment(7, 10, len(ip), ip[10:]), receiveFragment(7, 0, len(ip), ip[:10])} {
			out, err := p.receiveBSE(key, ctx, receiveWire(t, bse.Record{Type: bse.Fragment, Body: part}), time.Now(), 0)
			want := 0
			if i == 1 && suffix == 1 {
				want = 1
			}
			if err != nil || len(out) != want {
				t.Fatal("fragment source admission", len(out), err)
			}
		}
		if n, _ := ctx.reassembly.Usage(); n != 0 {
			t.Fatal("reassembly residue")
		}
	}
}

func TestBSEReceiveDummyCapsAndRetiredKey(t *testing.T) {
	p, key, ctx, caps := receiveFixture(t)
	for _, wire := range [][]byte{receiveWire(t), receiveWire(t, bse.Record{Type: 0xff}), receiveWire(t, bse.Record{Type: bse.RxCaps, Body: caps})} {
		if out, err := p.receiveBSE(key, ctx, wire, time.Now(), 0); err != nil || len(out) != 0 {
			t.Fatal("non-IP became traffic")
		}
	}
	if _, ok := key.bseCaps.Remote(); !ok {
		t.Fatal("valid caps missing")
	}
	p.device.DeleteKeypair(key)
	if _, err := p.receiveBSE(key, ctx, receiveWire(t), time.Now(), 0); err == nil {
		t.Fatal("retired key admitted")
	}
}

func TestBSEReceiveOldKeyDataWithoutNewCaps(t *testing.T) {
	p, old, ctx, caps := receiveFixture(t)
	deriveBSEKey(t, p, true)
	wire := receiveWire(t, bse.Record{Type: bse.RxCaps, Body: caps}, bse.Record{Type: bse.FullIP, Body: receiveIP(false, 1)})
	if out, err := p.receiveBSE(old, ctx, wire, time.Now(), 0); err != nil || len(out) != 1 {
		t.Fatal("old in-flight IP rejected", err)
	}
	if _, ok := old.bseCaps.Remote(); ok {
		t.Fatal("old announcement admitted")
	}
}

func TestBSEReceiveInvalidIPAndDuplicateCaps(t *testing.T) {
	p, key, ctx, caps := receiveFixture(t)
	invalid := receiveIP(false, 1)
	invalid[0] = 0x4f
	valid := receiveIP(false, 1)
	wire := receiveWire(t, bse.Record{Type: bse.FullIP, Body: invalid}, bse.Record{Type: bse.RxCaps, Body: caps}, bse.Record{Type: bse.RxCaps, Body: caps}, bse.Record{Type: bse.FullIP, Body: valid})
	if out, err := p.receiveBSE(key, ctx, wire, time.Now(), 0); err != nil || len(out) != 1 || !bytes.Equal(out[0][MessageTransportOffsetContent:], valid) {
		t.Fatal("independent IP validation", err)
	}
	if _, ok := key.bseCaps.Remote(); ok {
		t.Fatal("duplicate caps accepted")
	}
	if _, err := p.receiveBSE(key, ctx, valid, time.Now(), 0); err == nil {
		t.Fatal("raw legacy packet accepted as BSE")
	}
}
