// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package networkstate

import (
	"context"
	"net/netip"
	"testing"
)

func TestMonitorIgnoresUnroutedAddressFamily(t *testing.T) {
	initial := monitorSnapshot(t, "192.0.2.2", 1500, true)
	scan := &fakeScanner{snapshot: initial}
	m := &Monitor{ctx: context.Background(), scan: scan, current: State{Generation: 1, Snapshot: initial}, changes: make(chan State, 1)}
	for _, addr := range []string{"2001:db8::1/64", "2001:db8::2/64", ""} {
		next := initial.Clone()
		if addr != "" {
			next.Links[0].Addresses = append(next.Links[0].Addresses, netip.MustParsePrefix(addr))
		}
		scan.set(next)
		if err := m.rescan(); err != nil {
			t.Fatal(err)
		}
		if got := m.Current(); got.Generation != 1 || !got.Snapshot.Equal(next) {
			t.Fatalf("irrelevant address changed generation or lost snapshot: %+v", got)
		}
		if !initial.Equal(monitorSnapshot(t, "192.0.2.2", 1500, true)) {
			t.Fatal("comparison mutated input")
		}
	}
	select {
	case <-m.changes:
		t.Fatal("unexpected migration")
	default:
	}
	for _, tc := range []struct {
		name   string
		change func(*Snapshot)
	}{
		{"source", func(s *Snapshot) { s.Links[0].Addresses[0] = netip.MustParsePrefix("192.0.2.3/24") }},
		{"gateway", func(s *Snapshot) { s.Routes[0].Gateway = netip.MustParseAddr("192.0.2.254") }},
		{"mtu", func(s *Snapshot) { s.Links[0].MTU = 1400 }},
		{"link down", func(s *Snapshot) { s.Links[0].Up = false }},
		{"ipv6 route added", func(s *Snapshot) {
			s.Routes = append(s.Routes, Route{Family: FamilyIPv6, LinkIndex: s.Links[0].Index, Gateway: netip.MustParseAddr("fe80::1")})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := initial.Clone()
			tc.change(&next)
			if initial.transportEquivalent(next) {
				t.Fatal("real transport change ignored")
			}
		})
	}
	dual := initial.Clone()
	dual.Links[0].Addresses = append(dual.Links[0].Addresses, netip.MustParsePrefix("2001:db8::1/64"))
	dual.Routes = append(dual.Routes, Route{Family: FamilyIPv6, LinkIndex: dual.Links[0].Index})
	next := dual.Clone()
	next.Links[0].Addresses[1] = netip.MustParsePrefix("2001:db8::2/64")
	if dual.transportEquivalent(next) {
		t.Fatal("routed IPv6 source change ignored")
	}
}
