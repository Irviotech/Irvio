// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package winroute

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestSelectedRoutesAreIncrementalAndJournaled(t *testing.T) {
	m, b, j := fakeRoutes(t)
	a := netip.MustParseAddr("8.8.8.8")
	c := netip.MustParseAddr("2001:4860:4860::8888")
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a}); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureSelected(context.Background(), []netip.Addr{c, a}); err != nil {
		t.Fatal(err)
	}
	if j.r.Version != 3 || len(j.r.Prefixes) != 2 || b.adds != 2 {
		t.Fatal(j.r, b.adds)
	}
	for _, p := range j.r.Prefixes {
		if p.Bits() != p.Addr().BitLen() {
			t.Fatal("broad route", p)
		}
	}
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a}); err != nil {
		t.Fatal(err)
	}
	if len(j.r.Prefixes) != 2 || b.adds != 2 {
		t.Fatal("lost or duplicated retained route")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if len(b.routes) != 0 || len(j.r.Prefixes) != 0 {
		t.Fatal("cleanup residue")
	}
}

func TestSelectedRoutesPreserveOldRoutesOnFailure(t *testing.T) {
	m, b, j := fakeRoutes(t)
	a := netip.MustParseAddr("8.8.8.8")
	c := netip.MustParseAddr("1.1.1.1")
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a}); err != nil {
		t.Fatal(err)
	}
	b.failAdd = b.adds + 1
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a, c}); !errors.Is(err, errRouteInjected) {
		t.Fatal(err)
	}
	if len(j.r.Prefixes) != 1 || len(b.routes) != 1 {
		t.Fatal("previous route lost", j.r)
	}
	b.failAdd = 0
	if err := m.EnsureSelected(context.Background(), []netip.Addr{a, c}); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSelectedRoutesRefuseFullModeAndForeignRoutes(t *testing.T) {
	m, _, _ := fakeRoutes(t)
	if err := m.Ensure(context.Background(), true, false); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureSelected(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); !errors.Is(err, ErrRouteConflict) {
		t.Fatal(err)
	}
	m.Close()
	m, b, _ := fakeRoutes(t)
	defer m.Close()
	b.routes[netip.MustParsePrefix("8.8.8.8/32")] = true
	if err := m.EnsureSelected(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); !errors.Is(err, ErrRouteConflict) {
		t.Fatal(err)
	}
}
