// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"fmt"
	"testing"
)

func TestPacketizerSaturatedFeasibility(t *testing.T) {
	cases := []struct {
		size, count, s4 int
		independent     bool
		possible        bool
	}{
		{60, 1, 25, false, false}, {120, 1, 25, false, false},
		{280, 1, 25, false, true}, {1200, 1, 25, false, true},
		{1400, 1, 25, false, true}, {60, 8, 25, false, true},
		{60, 8, 25, true, false}, {120, 1, 12, false, true},
	}
	for _, ipv6 := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("v6=%t/ip=%d/n=%d/s4=%d/separate=%t", ipv6, tc.size, tc.count, tc.s4, tc.independent), func(t *testing.T) {
				packets := make([][]byte, tc.count)
				for i := range packets {
					packets[i] = sizedIP(tc.size)
				}
				ipHeader := uint64(20)
				if ipv6 {
					ipHeader = 40
				}
				core := uint64(tc.count) * (uint64(tc.size) + ipHeader + 40)
				var frames []Datagram
				if tc.independent {
					for i, packet := range packets {
						p, err := NewPacketizer(uint64(i+1), 1, 1400, 1500, tc.s4, ipv6)
						if err != nil {
							t.Fatal(err)
						}
						f, err := p.Plan(uint64(i+1), 1, [][]byte{packet})
						if err != nil {
							t.Fatal(err)
						}
						frames = append(frames, f...)
					}
				} else {
					p, err := NewPacketizer(1, 1, 1400, 1500, tc.s4, ipv6)
					if err != nil {
						t.Fatal(err)
					}
					frames, err = p.Plan(1, 1, packets)
					if err != nil {
						t.Fatal(err)
					}
				}
				var outer, cost, credit uint64
				for _, f := range frames {
					actual := uint64(len(f.Plaintext)) + ipHeader + 8 + 16 + 16 + uint64(tc.s4)
					if actual != f.OuterBytes || actual > 1400 {
						t.Fatal("outer size mismatch")
					}
					outer += actual
					credit += f.CoreCredit
					cost += DefenseCost(actual, f.CoreCredit)
				}
				if credit != core {
					t.Fatal("unique useful credit mismatch", credit, core)
				}
				wireRatio := float64(core) / float64(outer)
				steady, oneSecond := wireRatio, wireRatio
				if cost > 0 {
					steady = min(steady, 0.10*float64(core)/float64(cost))
					oneSecond = min(oneSecond, 0.13*float64(core)/float64(cost))
				}
				t.Logf("BSE_FEASIBILITY core=%d outer=%d defense=%d datagrams=%d steady_upper=%.6f one_second_upper=%.6f possible_87=%t", core, outer, cost, len(frames), steady, oneSecond, steady >= 0.87)
				if (steady >= 0.87) != tc.possible {
					t.Fatal("feasibility classification changed", steady)
				}
			})
		}
	}
}
