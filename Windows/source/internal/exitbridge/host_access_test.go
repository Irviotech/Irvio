// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitbridge

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestHostServicesRequireIndividualPermission(t *testing.T) {
	h := newHostTUN()
	var allowed atomic.Bool
	b, err := New(Config{TUN: h, Control: control, Limit: 8,
		HostAccess: func(ip netip.Addr) bool { return allowed.Load() && ip == downstream },
		Forward:    func(context.Context, *Peer, []byte) error { return ErrStale },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Attach(downstream, false); err != nil {
		t.Fatal(err)
	}
	other := downstream.Next()
	if _, err := b.Attach(other, false); err != nil {
		t.Fatal(err)
	}
	check := func(src, dst netip.Addr, port uint16, want bool) {
		t.Helper()
		_, _ = b.Write([][]byte{tcp(src, dst, 45000, port, 1)}, 0)
		select {
		case <-h.write:
			if !want {
				t.Fatalf("unexpected host delivery %s -> %s:%d", src, dst, port)
			}
		default:
			if want {
				t.Fatalf("missing host delivery port %d", port)
			}
		}
	}
	check(downstream, control.Addr(), 22, false)
	allowed.Store(true)
	for _, port := range []uint16{22, 3389, 5900} {
		check(downstream, control.Addr(), port, true)
		check(other, control.Addr(), port, false)
		check(downstream, other, port, false)
	}
	check(downstream, control.Addr(), 445, false)
	check(downstream, control.Addr(), 5901, false)
	allowed.Store(false)
	b.HostAccessBarrier()
	check(downstream, control.Addr(), 22, false)
	check(downstream, control.Addr(), control.Port(), true)
}
