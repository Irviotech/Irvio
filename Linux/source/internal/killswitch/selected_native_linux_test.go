// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package killswitch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/linuxroute"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/vishvananda/netlink"
)

func TestSelectedNativeProtection(t *testing.T) {
	if os.Getenv("IRVIO_SPLIT_NFT_NATIVE") != "1" {
		t.Skip("requires disposable network namespace")
	}
	links, err := netlink.LinkList()
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || links[0].Attrs().Name != "lo" {
		t.Fatal("refusing non-empty namespace")
	}
	tun := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "irviost0"}}
	wan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "irviowan0"}}
	for _, item := range []struct {
		link    netlink.Link
		address string
	}{{tun, "10.77.0.2/24"}, {wan, "192.0.2.2/24"}} {
		if err := netlink.LinkAdd(item.link); err != nil {
			t.Fatal(err)
		}
		defer netlink.LinkDel(item.link)
		if err := netlink.LinkSetUp(item.link); err != nil {
			t.Fatal(err)
		}
		a, err := netlink.ParseAddr(item.address)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(item.link, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wan.Attrs().Index, Gw: net.ParseIP("192.0.2.1")}); err != nil {
		t.Fatal(err)
	}
	policy, err := normalizePolicy(Policy{TableName: "irviosplit_test", TUNName: tun.Attrs().Name, BypassMark: linuxroute.IrvioBypassMark, SelectedOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	backend := NFTBackend{SelectedDestinations: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	installed, _, err := backend.Ensure(context.Background(), policy)
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Remove(context.Background())
	if snapshot, err := installed.Snapshot(context.Background()); err != nil || !snapshot.Complete {
		t.Fatal(snapshot, err)
	}
	send := func(address string, blocked bool) {
		t.Helper()
		connection, err := net.Dial("udp4", address+":44444")
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		if _, err := connection.Write([]byte("split-test")); err != nil && !(blocked && errors.Is(err, syscall.EPERM)) {
			t.Fatal(err)
		}
	}
	count := func(label string) uint64 {
		t.Helper()
		table, _, _, err := inspectSelectedTable(policy)
		if err != nil {
			t.Fatal(err)
		}
		rules, err := (&nftables.Conn{}).GetRules(table, &nftables.Chain{Table: table, Name: "output"})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			name, _ := userdata.GetString(r.UserData, userdata.TypeComment)
			if name == label {
				for _, e := range r.Exprs {
					if c, ok := e.(*expr.Counter); ok {
						return c.Packets
					}
				}
			}
		}
		t.Fatalf("counter %s missing", label)
		return 0
	}
	send("8.8.8.8", true)
	if count("block-dst4") == 0 {
		t.Fatal("selected WAN packet not blocked")
	}
	blockedBefore := count("block-dst4")
	send("1.1.1.1", false)
	if count("block-dst4") != blockedBefore {
		t.Fatal("ordinary WAN matched selected guard")
	}
	if snapshot, err := installed.Snapshot(context.Background()); err != nil || snapshot.Counters["accept-unselected"].Packets == 0 {
		t.Fatal("ordinary WAN blocked", snapshot, err)
	}
	_, destination, _ := net.ParseCIDR("8.8.8.8/32")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: tun.Attrs().Index, Dst: destination, Src: net.ParseIP("10.77.0.2"), Scope: netlink.SCOPE_LINK}); err != nil {
		t.Fatal(err)
	}
	send("8.8.8.8", false)
	if count("block-dst4") != blockedBefore {
		t.Fatal("tunnel packet matched WAN guard")
	}
	if count("accept-selected-tunnel") == 0 {
		t.Fatal("tunnel not permitted")
	}
	adopted, _, err := (NFTBackend{}).Ensure(context.Background(), policy)
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := readSelectedGuard(policy)
	if err != nil || len(addresses) != 1 {
		t.Fatal("guard lost on adoption", addresses, err)
	}
	if err := adopted.(*nftInstallation).UpdateSelectedDestinations(context.Background(), []netip.Addr{netip.MustParseAddr("1.1.1.1")}); err != nil {
		t.Fatal(err)
	}
	addresses, err = readSelectedGuard(policy)
	if err != nil || len(addresses) != 2 {
		t.Fatal("guard lost on update", addresses, err)
	}
	if err := adopted.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if table, err := findTable(selectedTableName(policy)); err != nil || table != nil {
		t.Fatal("guard residue", table, err)
	}
}
