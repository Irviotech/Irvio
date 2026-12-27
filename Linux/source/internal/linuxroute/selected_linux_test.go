// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package linuxroute

import (
	"context"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSelectedRoutesLeaveDefaultWANAndRetainOwnership(t *testing.T) {
	c := testConfig()
	c.SelectedOnly = true
	c.RejectIPv6 = true
	b := &fakeBackend{}
	m, err := apply(c, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range b.routes {
		if r.Table == c.OutTable {
			t.Fatal("initial user route", r)
		}
	}
	a := netip.MustParseAddr("8.8.8.8")
	v6 := netip.MustParseAddr("2001:4860:4860::8888")
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a, v6}); err != nil {
		t.Fatal(err)
	}
	count := len(b.routes)
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a}); err != nil {
		t.Fatal(err)
	}
	if len(b.routes) != count {
		t.Fatal("duplicate/revoked retained route")
	}
	rejected := false
	for _, r := range b.routes {
		if r.Table != c.OutTable {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if ones != bits {
			t.Fatal("broad route", r)
		}
		if bits == 128 {
			rejected = r.Type == unix.RTN_UNREACHABLE
		}
	}
	if !rejected {
		t.Fatal("unsupported IPv6 lacks unreachable route")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if len(b.routes) != 0 || len(b.rules) != 0 {
		t.Fatal("cleanup residue")
	}
}

func TestSelectedRouteFailureKeepsOwnedRoutes(t *testing.T) {
	c := testConfig()
	c.SelectedOnly = true
	b := &fakeBackend{}
	m, err := apply(c, b)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	a := netip.MustParseAddr("8.8.8.8")
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a}); err != nil {
		t.Fatal(err)
	}
	b.failAt = b.adds + 1
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a, netip.MustParseAddr("1.1.1.1")}); err == nil {
		t.Fatal("injected failure ignored")
	}
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a}); err != nil {
		t.Fatal("old route lost", err)
	}
}
