// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"net/netip"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/networkstate"
	"github.com/Irviodotnet/Irvio/internal/splittunnel"
)

func TestSplitWANBindingNeverGuessesInterface(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.2")
	link := networkstate.Link{Index: 3, Up: true, Addresses: []netip.Prefix{netip.PrefixFrom(ip, 24)}}
	snapshot := networkstate.Snapshot{Links: []networkstate.Link{link}}
	got, err := splitWANBinding(snapshot, ip)
	if err != nil || got.Index != 3 || got.Source != ip {
		t.Fatal(got, err)
	}
	other := link
	other.Index = 4
	snapshot.Links = append(snapshot.Links, other)
	if _, err := splitWANBinding(snapshot, ip); err == nil {
		t.Fatal("ambiguous source accepted")
	}
	if _, err := splitWANBinding(snapshot, netip.MustParseAddr("192.0.2.9")); err == nil {
		t.Fatal("missing source guessed")
	}
}

func TestSplitOldLeaseCannotSuspendNewBinding(t *testing.T) {
	dir := splitRuntimeTestDirectory(t)
	j, err := splittunnel.OpenActive(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	p, _ := splittunnel.NewPolicy(true, []string{"example.org"})
	state, err := j.Begin(p)
	if err != nil {
		t.Fatal(err)
	}
	noop := func(context.Context, []netip.Addr) error { return nil }
	e, err := splittunnel.NewEngine(context.Background(), j, state.ID, noop)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	exchange := func(context.Context, []byte, bool) ([]byte, error) { return nil, nil }
	if err := e.Bind(context.Background(), noop, exchange); err != nil {
		t.Fatal(err)
	}
	s := &splitSessionRouting{engine: e, token: 2}
	if err := (&splitSessionLease{owner: s, token: 1}).Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.EnsureDestinations(context.Background(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); err != nil {
		t.Fatal("stale cleanup suspended current session", err)
	}
	if err := (&splitSessionLease{owner: s, token: 2}).Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.EnsureDestinations(context.Background(), []netip.Addr{netip.MustParseAddr("1.1.1.1")}); err == nil {
		t.Fatal("closed lease still ready")
	}
}
