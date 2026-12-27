// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package killswitch

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/wfp"
)

func TestWindowsSelectedPolicyDoesNotDenyOtherWAN(t *testing.T) {
	c := windowsFixture()
	c.Network.SelectedOnly = true
	c.Network.SelectedDestinations = []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2001:4860:4860::8888")}
	rules, err := compileWindowsPolicy(c.Owner, c.Network)
	if err != nil {
		t.Fatal(err)
	}
	guards := 0
	for _, r := range rules {
		if r.Action != wfp.Block {
			continue
		}
		if r.Remote.IsValid() && r.Priority == 100 {
			guards++
			continue
		}
		if r.LocalInterface != c.Network.TunnelLUID {
			t.Fatal("ordinary WAN blocked", r)
		}
	}
	if guards != 4 {
		t.Fatal("missing ALE/transport IPv4/IPv6 guards", guards)
	}
	c.Network.TunnelLUID = 0
	rules, err = compileWindowsPolicy(c.Owner, c.Network)
	if err != nil {
		t.Fatal(err)
	}
	guards = 0
	for _, r := range rules {
		if r.Action == wfp.Block {
			if !r.Remote.IsValid() || r.Priority != 100 {
				t.Fatal("recovery blocks unrelated WAN", r)
			}
			guards++
		}
	}
	if guards != 4 {
		t.Fatal("recovery lost guard", guards)
	}
}

func TestWindowsSelectedPolicyDeterministicAndBounded(t *testing.T) {
	c := windowsFixture()
	c.Network.SelectedOnly = true
	a, b := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")
	c.Network.SelectedDestinations = []netip.Addr{a, b}
	first, err := compileWindowsPolicy(c.Owner, c.Network)
	if err != nil {
		t.Fatal(err)
	}
	c.Network.SelectedDestinations = []netip.Addr{b, a}
	second, err := compileWindowsPolicy(c.Owner, c.Network)
	if err != nil || !slices.Equal(first, second) {
		t.Fatal("unstable identity", err)
	}
	c.Network.SelectedDestinations = []netip.Addr{a, a}
	if _, err := compileWindowsPolicy(c.Owner, c.Network); err == nil {
		t.Fatal("duplicate accepted")
	}
	c.Network.SelectedDestinations = make([]netip.Addr, 4097)
	if _, err := compileWindowsPolicy(c.Owner, c.Network); err == nil {
		t.Fatal("unbounded policy")
	}
	c.Network.SelectedDestinations = []netip.Addr{a}
	c.Network.SelectedOnly = false
	if _, err := compileWindowsPolicy(c.Owner, c.Network); err == nil {
		t.Fatal("silent mode change")
	}
}
