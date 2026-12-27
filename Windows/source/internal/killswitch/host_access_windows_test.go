// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package killswitch

import (
	"net/netip"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/hostaccess"
	"github.com/Irviodotnet/Irvio/internal/wfp"
)

func TestHostServiceGrantsAreExactClients(t *testing.T) {
	c := windowsFixture()
	client := netip.MustParseAddr("10.17.0.2")
	e := &WindowsExitControl{Interface: 99, Local: netip.MustParseAddrPort("10.17.0.1:51822"), Clients: netip.MustParsePrefix("10.17.0.0/24"), HostClients: []netip.Addr{client}}
	c.Network.ExitControl = e
	rules, err := compileWindowsPolicy(c.Owner, c.Network)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, r := range rules {
		if r.Action != wfp.Permit || !hostaccess.AllowsTCP(r.LocalPort) {
			continue
		}
		count++
		if r.LocalInterface != e.Interface || r.LocalAddress != e.Local.Addr() || r.Remote != netip.PrefixFrom(client, 32) || r.Protocol != 6 {
			t.Fatalf("broad host service grant: %+v", r)
		}
	}
	if count == 0 {
		t.Fatal("missing host service grants")
	}
	for _, bad := range []string{"10.18.0.2", "10.17.0.1", "::1"} {
		e.HostClients = []netip.Addr{netip.MustParseAddr(bad)}
		if _, err := compileWindowsPolicy(c.Owner, c.Network); err == nil {
			t.Fatalf("accepted invalid host client %s", bad)
		}
	}
}
