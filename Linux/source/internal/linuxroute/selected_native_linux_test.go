// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package linuxroute

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestSelectedNativeRouting(t *testing.T) {
	if os.Getenv("IRVIO_SPLIT_ROUTE_NATIVE") != "1" {
		t.Skip("requires disposable network namespace")
	}
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || links[0].Attrs().Name != "lo" {
		t.Fatal("refusing a non-empty network namespace")
	}
	tun := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "irviost0"}}
	wan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "irviowan0"}}
	for _, link := range []netlink.Link{tun, wan} {
		if err := netlink.LinkAdd(link); err != nil {
			t.Fatal(err)
		}
		defer netlink.LinkDel(link)
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []struct {
		link    netlink.Link
		address string
	}{{tun, "10.77.0.2/24"}, {wan, "192.0.2.2/24"}} {
		address, err := netlink.ParseAddr(item.address)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(item.link, address); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wan.Attrs().Index, Gw: net.ParseIP("192.0.2.1")}); err != nil {
		t.Fatal(err)
	}
	c := testConfig()
	c.SelectedOnly = true
	c.RejectIPv6 = true
	c.TUNIndex = tun.Attrs().Index
	c.TUNName = tun.Attrs().Name
	c.WANIPv4.LinkIndex = wan.Attrs().Index
	m, err := apply(c, netlinkBackend{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	check := func(ip string, index int) {
		t.Helper()
		routes, err := netlink.RouteGet(net.ParseIP(ip))
		if err != nil || len(routes) != 1 || routes[0].LinkIndex != index {
			t.Fatalf("%s: routes=%v error=%v want interface=%d", ip, routes, err, index)
		}
	}
	check("8.8.8.8", wan.Attrs().Index)
	// The kernel reports an IPv6 reject route on loopback on the next dump.
	if err := m.EnsureSelected(context.Background(), []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")}); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureSelected(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	check("8.8.8.8", tun.Attrs().Index)
	check("1.1.1.1", wan.Attrs().Index)
	if err := m.EnsureSelected(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	check("8.8.8.8", wan.Attrs().Index)
}
