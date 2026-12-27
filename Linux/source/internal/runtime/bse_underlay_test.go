// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package runtime

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/Irviodotnet/Irvio/internal/networkstate"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEUnderlayCeiling(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, controlled := range []bool{false, true} {
			o, p := runtimeBSEFixture(t)
			p.OuterIPv6 = ipv6
			if controlled {
				m := bse.ModeProfile{MinSlots: 2, MaxSlots: 4, MinInterval: 100 * time.Microsecond, MaxInterval: 250 * time.Microsecond, MinOuterBytes: 128, MaxOuterBytes: 1400}
				p.ControlledScheduler = true
				p.ModePolicy = bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024}
				p.Schedule = bse.ScheduleProfile{Active: m, Bulk: m, MaxHold: time.Millisecond}
			}
			config := awg.Config{Obfuscation: o, BSE: p}
			before, err := config.ProfileHash()
			if err != nil {
				t.Fatal(err)
			}
			source := netip.MustParseAddr("192.0.2.2")
			family := networkstate.FamilyIPv4
			other := networkstate.FamilyIPv6
			if ipv6 {
				source = netip.MustParseAddr("2001:db8::2")
				family, other = other, family
			}
			s := networkstate.Snapshot{
				Links:  []networkstate.Link{{Index: 7, Up: true, MTU: 1300, Addresses: []netip.Prefix{netip.PrefixFrom(source, source.BitLen())}}, {Index: 8, Up: true, MTU: 500}},
				Routes: []networkstate.Route{{LinkIndex: 7, Family: family, MTU: 1200}, {LinkIndex: 7, Family: other, MTU: 500}, {LinkIndex: 8, Family: family, MTU: 500}},
			}
			got, err := limitBSEToUnderlay(config, s, source)
			if err != nil {
				t.Fatal(err)
			}
			after, err := got.ProfileHash()
			if err != nil || before != after || got.BSE.OuterMTU != 1200 || got.BSE.Domain != p.Domain || p.OuterMTU != 1400 || got.Obfuscation != o {
				t.Fatal("wire identity, budget or ownership changed", err)
			}
			if controlled && (got.BSE.Schedule.Active.MaxOuterBytes != 1200 || got.BSE.Schedule.Bulk.MaxOuterBytes != 1200 || p.Schedule.Active.MaxOuterBytes != 1400) {
				t.Fatal("scheduler ceiling/snapshot")
			}
			packetizer, err := bse.NewPacketizer(1, 1, got.BSE.OuterMTU, 1500, int(o.TransportPadding), ipv6)
			if err != nil {
				t.Fatal(err)
			}
			ip := make([]byte, 1420)
			ip[0] = 0x45
			binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
			packets, err := packetizer.Plan(1, 1, [][]byte{ip})
			if err != nil || len(packets) != 2 {
				t.Fatal("fragmentation at local ceiling", len(packets), err)
			}
			for _, packet := range packets {
				if packet.OuterBytes > 1200 {
					t.Fatal("oversized BSE datagram")
				}
			}
			s.Links[0].MTU = 9000
			s.Routes[0].MTU = 9000
			rebuilt, err := limitBSEToUnderlay(config, s, source)
			if err != nil || rebuilt.BSE.OuterMTU != 1400 || got.BSE.OuterMTU != 1200 {
				t.Fatal("generation rebuild mutated prior profile", err)
			}
			s.Links[0].MTU = 80
			if _, err := limitBSEToUnderlay(config, s, source); err == nil {
				t.Fatal("impossible local ceiling accepted")
			}
			unknown, err := limitBSEToUnderlay(config, networkstate.Snapshot{}, source)
			if err != nil || unknown.BSE.OuterMTU != 1400 {
				t.Fatal("unknown MTU changed explicit ceiling", err)
			}
			if _, err := limitBSEToUnderlay(config, s, netip.Addr{}); err == nil {
				t.Fatal("missing source accepted")
			}
		}
	}
}

func TestBSEUnderlayLegacyNoop(t *testing.T) {
	if c, err := limitBSEToGeneration(awg.Config{}, nil); err != nil || c.BSE != nil {
		t.Fatal("legacy changed", err)
	}
}
