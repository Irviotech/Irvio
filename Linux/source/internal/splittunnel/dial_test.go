// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"testing"
)

func TestDNSDialRequiresExplicitMatchingFamily(t *testing.T) {
	control := func(string, string, syscall.RawConn) error { t.Fatal("invalid request opened socket"); return nil }
	source := netip.MustParseAddr("192.0.2.2")
	for _, tc := range []struct{ network, endpoint string }{
		{"udp", "[2001:4860:4860::8888]:53"},
		{"tcp", "127.0.0.1:53"},
		{"tcp", "8.8.8.8:0"},
		{"ip", "8.8.8.8:53"},
		{"udp", "0.0.0.0:53"},
	} {
		conn, err := dialDNS(context.Background(), tc.network, netip.MustParseAddrPort(tc.endpoint), source, control)
		if !errors.Is(err, ErrInvalid) || conn != nil {
			t.Fatal(tc, conn, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dialDNS(ctx, "udp", netip.MustParseAddrPort("8.8.8.8:53"), source, control); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestDNSBindingsRejectImplicitInterface(t *testing.T) {
	for _, b := range []DNSInterface{{}, {Index: 1, Source: netip.MustParseAddr("127.0.0.1")}, {Source: netip.MustParseAddr("192.0.2.2")}} {
		if b.valid() {
			t.Fatal(b)
		}
	}
	b := DNSInterface{Index: 12345, Source: netip.MustParseAddr("192.0.2.2")}
	if _, err := NewPinnedDNSDial(b, b); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
