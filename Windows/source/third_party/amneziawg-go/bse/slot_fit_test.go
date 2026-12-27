// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"reflect"
	"testing"
)

func TestFitWholePacketsAndSuffixFunding(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		p, _ := NewPacketizer(1, 1, 1500, 1500, 12, ipv6)
		packets := [][]byte{sizedIP(100), sizedIP(100), sizedIP(200)}
		slots := []Slot{{OuterBytes: uint32(p.overhead + 8 + 100)}, {OuterBytes: uint32(p.overhead + 12 + 300)}, {OuterBytes: 1500}}
		counts, escape, err := p.FitWholePackets(1, 1, packets, slots)
		if err != nil || !reflect.DeepEqual(counts, []int{1, 2, 0}) {
			t.Fatal(counts, err)
		}
		if p.nextID != 0 {
			t.Fatal("planning consumed PacketID")
		}
		for start := 0; start < len(packets); start++ {
			frames, err := p.Plan(1, 1, packets[start:])
			if err != nil {
				t.Fatal(err)
			}
			var cost uint64
			for _, frame := range frames {
				cost += DefenseCost(frame.OuterBytes, frame.CoreCredit)
			}
			if cost > escape {
				t.Fatal("unfunded suffix", start, cost, escape)
			}
		}
		for _, bad := range [][]Slot{nil, {{OuterBytes: 1}}, {{OuterBytes: 1501}}, {{OuterBytes: uint32(p.overhead + 8 + 100)}}} {
			if _, _, err := p.FitWholePackets(1, 1, packets, bad); err == nil {
				t.Fatal("invalid fit accepted", bad)
			}
		}
		if _, _, err := p.FitWholePackets(2, 1, packets, slots); err == nil {
			t.Fatal("wrong peer")
		}
		if _, _, err := p.FitWholePackets(1, 1, [][]byte{sizedIP(1500)}, slots); err == nil {
			t.Fatal("fragment scheduled as whole IP")
		}
	}
}
