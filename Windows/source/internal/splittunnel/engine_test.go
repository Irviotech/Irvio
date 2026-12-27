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
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPrimeListedUsesTunnelBeforeFirstClientLookup(t *testing.T) {
	j, err := OpenActive(storeDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	p, _ := NewPolicy(true, []string{"2ip.io", "missing.example"})
	st, err := j.Begin(p)
	if err != nil {
		t.Fatal(err)
	}
	protected := 0
	e, err := NewEngine(context.Background(), j, st.ID, func(_ context.Context, ips []netip.Addr) error { protected = len(ips); return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	var routed []netip.Addr
	exchange := func(_ context.Context, q []byte, selected bool) ([]byte, error) {
		var m dnsmessage.Message
		if err := m.Unpack(q); err != nil {
			return nil, err
		}
		if !selected || m.Questions[0].Type != dnsmessage.TypeA {
			t.Error("wrong DNS path or family")
		}
		if m.Questions[0].Name.String() == "missing.example." {
			return nil, errors.New("offline")
		}
		return dnsAnswer(q, nil)
	}
	if err := e.Bind(context.Background(), func(_ context.Context, ips []netip.Addr) error {
		if protected != len(ips) {
			t.Error("missing guards")
		}
		routed = ips
		return nil
	}, exchange); err != nil {
		t.Fatal(err)
	}
	if err := e.PrimeListed(context.Background(), true, false); err != nil {
		t.Fatal(err)
	}
	saved, err := j.Snapshot()
	if err != nil || len(routed) != 1 || routed[0].String() != "8.8.8.8" || len(saved.Addresses) != 1 || saved.Addresses[0] != routed[0] {
		t.Fatal(routed, saved, err)
	}
}

func TestEngineJournalDNSAndRebind(t *testing.T) {
	j, err := OpenActive(storeDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	p, _ := NewPolicy(true, []string{"x.com"})
	state, err := j.Begin(p)
	if err != nil {
		t.Fatal(err)
	}
	protected, routed := 0, 0
	e, err := NewEngine(context.Background(), j, state.ID, func(ctx context.Context, a []netip.Addr) error { protected = len(a); return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	query := dnsQuery(t, "x.com.", dnsmessage.TypeA)
	data, err := e.Handler().Handle(context.Background(), query)
	responseCode(t, data, err, dnsmessage.RCodeServerFailure)
	exchange := func(ctx context.Context, p []byte, selected bool) ([]byte, error) { return dnsAnswer(p, nil) }
	if err := e.PrepareDirect(exchange); err != nil {
		t.Fatal(err)
	}
	data, err = e.Handler().Handle(context.Background(), query)
	responseCode(t, data, err, dnsmessage.RCodeServerFailure)
	data, err = e.Handler().Handle(context.Background(), dnsQuery(t, "example.org.", dnsmessage.TypeA))
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	route := func(ctx context.Context, a []netip.Addr) error {
		if len(a) > protected {
			t.Fatal("route before protection")
		}
		routed = len(a)
		return nil
	}
	if err := e.Bind(context.Background(), route, exchange); err != nil {
		t.Fatal(err)
	}
	data, err = e.Handler().Handle(context.Background(), query)
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	persisted, err := j.Snapshot()
	if err != nil || len(persisted.Addresses) != 1 || protected != 1 || routed != 1 {
		t.Fatal(persisted, protected, routed, err)
	}
	e.Suspend()
	data, err = e.Handler().Handle(context.Background(), query)
	responseCode(t, data, err, dnsmessage.RCodeServerFailure)
	data, err = e.Handler().Handle(context.Background(), dnsQuery(t, "example.org.", dnsmessage.TypeA))
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	if err := e.Bind(context.Background(), func(context.Context, []netip.Addr) error { return errors.New("route failed") }, exchange); err == nil {
		t.Fatal("bind falsely ready")
	}
	data, err = e.Handler().Handle(context.Background(), query)
	responseCode(t, data, err, dnsmessage.RCodeServerFailure)
	if err := e.Bind(context.Background(), route, exchange); err != nil {
		t.Fatal(err)
	}
	data, err = e.Handler().Handle(context.Background(), query)
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	e.Close()
	restored := 0
	recovered, err := NewEngine(context.Background(), j, state.ID, func(ctx context.Context, a []netip.Addr) error { restored = len(a); return nil })
	if err != nil || restored != 1 {
		t.Fatal(restored, err)
	}
	defer recovered.Close()
	data, err = recovered.Handler().Handle(context.Background(), query)
	responseCode(t, data, err, dnsmessage.RCodeServerFailure)
}
