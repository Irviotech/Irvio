// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package windns

import (
	"context"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLocalResolverRecoversUpstreamsWithoutLoopbackRecursion(t *testing.T) {
	m, b, j := fixture(t)
	baseline := b.s
	upstreams := []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	if err := m.ApplyLocalResolverWithUpstreams(context.Background(), netip.MustParseAddr("127.0.0.55"), netip.IPv6Loopback(), upstreams); err != nil {
		t.Fatal(err)
	}
	if err := validateRecord(j.r); err != nil || j.r.Version != 2 {
		t.Fatal(j.r, err)
	}
	recovered, err := newManager(b.s.Interface, b, j)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := recovered.RecoveredUpstreams()
	if err != nil || !ok || !reflect.DeepEqual(got, upstreams) {
		t.Fatal(got, ok, err)
	}
	if err := recovered.Restore(context.Background()); err != nil || b.s != baseline {
		t.Fatal(b.s, err)
	}
	got, ok, err = recovered.RecoveredUpstreams()
	if err != nil || ok || len(got) != 0 {
		t.Fatal(got, ok, err)
	}
}

func TestLocalResolverRejectsCorruptUpstreamJournal(t *testing.T) {
	m, _, j := fixture(t)
	if err := m.ApplyLocalResolverWithUpstreams(context.Background(), netip.MustParseAddr("127.0.0.55"), netip.IPv6Loopback(), []netip.Addr{netip.MustParseAddr("192.168.1.1")}); err != nil {
		t.Fatal(err)
	}
	valid := j.r
	for _, upstreams := range [][2]string{{}, {"127.0.0.55", ""}, {"192.168.1.1", "::1"}, {"::1", ""}, {"192.168.1.1,192.168.1.1", ""}} {
		bad := valid
		bad.Upstreams = upstreams
		if err := validateRecord(bad); err == nil {
			t.Fatal("accepted corrupt upstreams", upstreams)
		}
	}
}

func TestLocalResolverOwnership(t *testing.T) {
	m, b, j := fixture(t)
	baseline := b.s
	v4, v6 := netip.MustParseAddr("127.0.0.55"), netip.IPv6Loopback()
	if err := m.Apply(context.Background(), []netip.Addr{v4, v6}); err == nil || b.sets != 0 {
		t.Fatal("full tunnel accepted loopback")
	}
	if err := m.ApplyLocalResolver(context.Background(), v4, v6); err != nil {
		t.Fatal(err)
	}
	if b.s.IPv4.Servers != v4.String() || b.s.IPv6.Servers != v6.String() {
		t.Fatal(b.s)
	}
	if err := validateRecord(j.r); err != nil {
		t.Fatal(err)
	}
	recovered, err := newManager(b.s.Interface, b, j)
	if err != nil {
		t.Fatal(err)
	}
	if err := recovered.Restore(context.Background()); err != nil || b.s != baseline {
		t.Fatal(b.s, err)
	}
}

func TestLocalResolverRejectsPartialFamilyAndRollsBack(t *testing.T) {
	m, b, _ := fixture(t)
	baseline := b.s
	v4, v6 := netip.MustParseAddr("127.0.0.55"), netip.IPv6Loopback()
	for _, pair := range [][2]netip.Addr{{v4, {}}, {netip.MustParseAddr("8.8.8.8"), v6}, {v4, netip.MustParseAddr("2001:db8::1")}} {
		if err := m.ApplyLocalResolver(context.Background(), pair[0], pair[1]); err == nil || b.sets != 0 {
			t.Fatal(pair, err)
		}
	}
	b.failAt = 2
	if err := m.ApplyLocalResolver(context.Background(), v4, v6); err == nil || b.s != baseline {
		t.Fatal("partial DNS update not rolled back", b.s, err)
	}
}

func TestNativeLocalResolverRestoration(t *testing.T) {
	owner, _ := nativeOwner(t)
	baseline, err := Read(owner.LUID())
	if err != nil {
		t.Fatal(err)
	}
	m, err := Open(owner.LUID(), filepath.Join(t.TempDir(), "dns"))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	v4, v6 := netip.MustParseAddr("127.0.0.55"), netip.IPv6Loopback()
	if err := m.ApplyLocalResolver(context.Background(), v4, v6); err != nil {
		t.Fatal(err)
	}
	current, err := Read(owner.LUID())
	if err != nil || current.IPv4.Servers != v4.String() || current.IPv6.Servers != v6.String() {
		t.Fatal(current, err)
	}
	if err := m.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	current, err = Read(owner.LUID())
	if err != nil || current != baseline {
		t.Fatal("DNS baseline differs", current, baseline, err)
	}
}
