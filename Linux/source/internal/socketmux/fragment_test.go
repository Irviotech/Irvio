// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package socketmux

import (
	"context"
	"testing"
)

func TestUnfragmentedWritesRestoreControlPolicy(t *testing.T) {
	for _, family := range []AddressFamily{IPv4, IPv6} {
		config := ipv4Config()
		if family == IPv6 {
			requireIPv6(t)
			config = ipv6Config()
		}
		mux := newTestMux(t, config)
		receiver := listenTestUDP(t, family)
		destination := localAddrPort(t, receiver)
		socket, err := mux.socketForDestination(destination)
		if err != nil {
			t.Fatal(err)
		}
		original, _, enforced, err := fragmentSocketOption(socket.conn, family)
		if err != nil {
			t.Fatal(err)
		}
		for _, noFragment := range []bool{true, true, false, true, false} {
			write := mux.Control().WriteTo
			if noFragment {
				write = mux.Data().WriteToUnfragmented
			}
			if _, err := write(context.Background(), []byte("payload"), destination); err != nil {
				t.Fatal(err)
			}
			payload, source := readPhysical(t, receiver)
			if string(payload) != "payload" || source.Port() != mux.Port() {
				t.Fatal("socket identity/delivery changed")
			}
			got, _, _, err := fragmentSocketOption(socket.conn, family)
			want := original
			if noFragment {
				want = enforced
			}
			if err != nil || got != want {
				t.Fatal("socket policy mismatch", got, want, err)
			}
		}
		if _, err := mux.Data().WriteToUnfragmented(nil, nil, destination); err == nil {
			t.Fatal("nil context accepted")
		}
	}
}
