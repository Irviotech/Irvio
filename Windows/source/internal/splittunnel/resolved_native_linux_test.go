// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func TestNativeResolvedLoopbackForwarder(t *testing.T) {
	if os.Getenv("IRVIO_SPLIT_RESOLVED_NATIVE") != "1" {
		t.Skip("requires lab host resolved and root")
	}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "irviodnstest"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(link)
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	a, _ := netlink.ParseAddr("169.254.254.53/32")
	if err := netlink.AddrAdd(link, a); err != nil {
		t.Fatal(err)
	}
	s, _, _ := newFixture(t)
	h, _ := NewDNSHandler(s, func(_ context.Context, packet []byte, _ bool) ([]byte, error) { return dnsAnswer(packet, nil) })
	server, err := ListenDNS(context.Background(), netip.MustParseAddrPort("127.0.0.55:53"), h, 4, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	command := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		data, err := exec.CommandContext(ctx, "/usr/bin/resolvectl", args...).CombinedOutput()
		return string(data), err
	}
	defer func() {
		if out, err := command("revert", link.Attrs().Name); err != nil {
			t.Error(out, err)
		}
	}()
	for _, args := range [][]string{{"dns", link.Attrs().Name, "127.0.0.55"}, {"domain", link.Attrs().Name, "~split-fixture.irvio.net"}, {"default-route", link.Attrs().Name, "no"}} {
		if out, err := command(args...); err != nil {
			t.Fatal(out, err)
		}
	}
	out, err := command("query", "--type=A", "--cache=no", "split-check.split-fixture.irvio.net")
	if err != nil || !strings.Contains(out, "8.8.8.8") {
		t.Fatal(out, err)
	}
	t.Log("resolved per-link DNS successfully reached owned loopback listener")
}
