// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestNativeResolverLinkOwnership(t *testing.T) {
	if os.Getenv("IRVIO_SPLIT_RESOLVER_OWNER_NATIVE") != "1" {
		t.Skip("requires empty disposable netns")
	}
	links, err := netlink.LinkList()
	if err != nil || len(links) != 1 || links[0].Attrs().Name != "lo" {
		t.Fatal("refusing nonempty namespace", err)
	}
	conflict := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "conflicting"}}
	if err := netlink.LinkAdd(conflict); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(conflict)
	address, _ := netlink.ParseAddr("169.254.240.53/32")
	if err := netlink.AddrAdd(conflict, address); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("ab", 16)
	owner, err := OpenLinuxResolverLink(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	link, err := owner.current()
	if err != nil {
		actual, lookupErr := netlink.LinkByName(resolverLinkName)
		if lookupErr == nil {
			t.Logf("owner index=%d actual=%+v type=%s", owner.index, actual.Attrs(), actual.Type())
		}
		t.Fatal(err)
	}
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil || len(addresses) != 1 || addresses[0].IP.String() != "169.254.241.53" {
		t.Fatal(addresses, err)
	}
	if _, err := OpenLinuxResolverLink(context.Background(), strings.Repeat("cd", 16)); err == nil {
		t.Fatal("adopted another session")
	}
	adopted, err := OpenLinuxResolverLink(context.Background(), id)
	if err != nil || adopted.index != owner.index {
		t.Fatal(adopted, err)
	}
	if err := adopted.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := netlink.LinkByName(resolverLinkName); err == nil {
		t.Fatal("resolver link residue")
	}
	if _, err := netlink.LinkByName(conflict.Attrs().Name); err != nil {
		t.Fatal("foreign interface removed", err)
	}
}
