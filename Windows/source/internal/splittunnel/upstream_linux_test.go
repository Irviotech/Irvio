// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"errors"
	"net/netip"
	"testing"
)

func TestResolvedUpstreamUsesOnlyWAN(t *testing.T) {
	b := DNSInterface{Index: 3, Source: netip.MustParseAddr("192.168.88.2")}
	data := []byte(`[{"servers":[{"address":[9,9,9,9]}]},{"ifindex":15,"servers":[{"address":[1,1,1,1],"ifindex":15}]},{"ifindex":3,"servers":[{"address":[192,168,88,1],"port":53,"ifindex":3},{"addressString":"127.0.0.55"},{"addressString":"192.168.88.1"}]}]`)
	got, err := parseResolvedUpstreams(data, b)
	if err != nil || len(got) != 1 || got[0].String() != "192.168.88.1:53" {
		t.Fatal(got, err)
	}
	got, err = parseResolvedUpstreams([]byte(`[{"servers":[{"addressString":"9.9.9.9"}]}]`), b)
	if err != nil || len(got) != 1 || got[0].String() != "9.9.9.9:53" {
		t.Fatal(got, err)
	}
	for _, data := range []string{`[]`, `[{"ifindex":3,"servers":[{"addressString":"127.0.0.55"}]}]`, `[{"ifindex":3,"servers":[{"addressString":"192.168.88.1","ifindex":15}]}]`} {
		if _, err := parseResolvedUpstreams([]byte(data), b); !errors.Is(err, ErrNotReady) {
			t.Fatal(data, err)
		}
	}
}
