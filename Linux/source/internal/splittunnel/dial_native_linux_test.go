// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/linuxroute"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestNativeDNSPinning(t *testing.T) {
	if os.Getenv("IRVIO_SPLIT_DNS_PIN_NATIVE") != "1" {
		t.Skip("requires disposable empty netns")
	}
	links, err := netlink.LinkList()
	if err != nil || len(links) != 1 || links[0].Attrs().Name != "lo" {
		t.Fatal("refusing nonempty namespace", err)
	}
	wan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "splitwan"}}
	tun := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "splittun"}}
	for _, item := range []struct {
		link    netlink.Link
		address string
	}{{wan, "192.0.2.2/24"}, {tun, "10.77.0.2/24"}} {
		if err := netlink.LinkAdd(item.link); err != nil {
			t.Fatal(err)
		}
		defer netlink.LinkDel(item.link)
		if err := netlink.LinkSetUp(item.link); err != nil {
			t.Fatal(err)
		}
		a, _ := netlink.ParseAddr(item.address)
		if err := netlink.AddrAdd(item.link, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wan.Attrs().Index, Gw: net.ParseIP("192.0.2.1")}); err != nil {
		t.Fatal(err)
	}
	_, prefix, _ := net.ParseCIDR("8.8.8.8/32")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: tun.Attrs().Index, Dst: prefix, Scope: netlink.SCOPE_LINK}); err != nil {
		t.Fatal(err)
	}
	dial, err := NewPinnedDNSDial(DNSInterface{Index: wan.Attrs().Index, Source: netip.MustParseAddr("192.0.2.2")}, DNSInterface{Index: tun.Attrs().Index, Source: netip.MustParseAddr("10.77.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []bool{false, true} {
		endpoint, device, mark := "1.1.1.1:53", wan.Attrs().Name, int(linuxroute.IrvioBypassMark)
		if selected {
			endpoint, device, mark = "8.8.8.8:53", tun.Attrs().Name, 0
		}
		conn, err := dial(context.Background(), "udp", netip.MustParseAddrPort(endpoint), selected)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := conn.(syscall.Conn).SyscallConn()
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		var nativeErr error
		err = raw.Control(func(fd uintptr) {
			got, readErr := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
			if readErr != nil {
				nativeErr = readErr
				return
			}
			if got != device {
				t.Errorf("device=%q want=%q", got, device)
			}
			gotMark, readErr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
			if readErr != nil {
				nativeErr = readErr
				return
			}
			if gotMark != mark {
				t.Errorf("mark=%d want=%d", gotMark, mark)
			}
		})
		conn.Close()
		if err != nil || nativeErr != nil {
			t.Fatal(err, nativeErr)
		}
	}
	if err := netlink.LinkDel(tun); err != nil {
		t.Fatal(err)
	}
	if conn, err := dial(context.Background(), "udp", netip.MustParseAddrPort("8.8.8.8:53"), true); err == nil {
		conn.Close()
		t.Fatal("missing tunnel fell back to WAN")
	}
}
