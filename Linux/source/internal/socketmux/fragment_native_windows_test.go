// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package socketmux

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/winroute"
	"golang.org/x/sys/windows"
)

func TestWindowsNativeUnfragmentedMTURejection(t *testing.T) {
	value := os.Getenv("IRVIO_BSE_DF_TEST_TARGET")
	if value == "" {
		t.Skip("requires explicit isolated Windows lab IPv4 destination")
	}
	target, err := netip.ParseAddrPort(value)
	if err != nil || !target.Addr().Is4() || target.Port() == 0 {
		t.Fatal("invalid explicit target", err)
	}
	path, err := winroute.ResolveUnderlay(target.Addr(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if path.MTU < 576 || path.MTU > MaxUDPPayloadSize {
		t.Fatal("unsupported fixture MTU", path.MTU)
	}
	cfg := ipv4Config()
	cfg.IPv4Bind = path.Binding.Source
	cfg.MaxDatagramSize = MaxUDPPayloadSize
	mux := newTestMux(t, cfg)
	socket, err := mux.socketForDestination(target)
	if err != nil {
		t.Fatal(err)
	}
	original, _, _, err := fragmentSocketOption(socket.conn, IPv4)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 3; i++ {
		n, err := mux.Data().WriteToUnfragmented(ctx, make([]byte, int(path.MTU)), target)
		if !errors.Is(err, windows.WSAEMSGSIZE) {
			t.Fatalf("oversized datagram not rejected: n=%d err=%v mtu=%d", n, err, path.MTU)
		}
		// Winsock may report a nonzero byte count alongside a rejected send.
		t.Logf("oversized send rejected: n=%d err=%v", n, err)
	}
	if stats := mux.Stats(); stats.IPv4.TransmittedPackets != 0 {
		t.Fatal("oversized datagram counted sent", stats)
	}
	if _, err := mux.Control().WriteTo(ctx, []byte("IRVIO lab control probe"), target); err != nil {
		t.Fatal("control send after rejected BSE", err)
	}
	policy, _, _, err := fragmentSocketOption(socket.conn, IPv4)
	if err != nil || policy != original {
		t.Fatal("control policy not restored", policy, original, err)
	}
	t.Logf("native Windows IPv4 MTU=%d rejected three oversized BSE sends with WSAEMSGSIZE; ordinary control policy restored", path.MTU)
}
