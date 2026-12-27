// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/productintent"
	irvioruntime "github.com/Irviodotnet/Irvio/internal/runtime"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
)

func TestSplitProductFreezesUntilNextConnect(t *testing.T) {
	dir := splitProductDirectory(t)
	d := &desktopController{dataDir: dir, intent: productintent.Store{Path: filepath.Join(dir, "session-state")}}
	t.Cleanup(func() { d.closeSplitStoresLocked() })
	ctx := context.Background()
	state, err := d.SplitTunnel(ctx, &localv1.SplitTunnelPolicy{Enabled: true, Domains: []string{"YouTube.com"}})
	if err != nil || !state.Saved.Enabled {
		t.Fatal(state, err)
	}
	if err := d.freezeSplitLocked(); err != nil {
		t.Fatal(err)
	}
	config := &irvioruntime.ProductionConfig{ConnectCountry: "NL"}
	if err := d.configureSplitLocked(config); err != nil {
		t.Fatal(err)
	}
	id := config.SplitSessionID
	if id == "" {
		t.Fatal("missing immutable policy ID")
	}
	state, err = d.SplitTunnel(ctx, &localv1.SplitTunnelPolicy{Enabled: false, Domains: []string{"x.com"}})
	if err != nil || !state.PendingNextConnection || !state.ActiveEnabled {
		t.Fatal(state, err)
	}
	active, err := config.SplitJournal.Snapshot()
	if err != nil || active.ID != id || active.Policy.Domains()[0] != "youtube.com" {
		t.Fatal(active, err)
	}
	if err := d.closeSplitStoresLocked(); err != nil {
		t.Fatal(err)
	}
	recovered := &desktopController{dataDir: dir, intent: d.intent}
	defer recovered.closeSplitStoresLocked()
	if err := recovered.restoreSplitLocked(id); err != nil {
		t.Fatal(err)
	}
	if err := recovered.configureSplitLocked(config); err != nil {
		t.Fatal(err)
	}
	if err := recovered.restoreSplitLocked("00000000000000000000000000000000"); err == nil {
		t.Fatal("stale intent accepted")
	}
	if err := recovered.clearSplitLocked(); err != nil {
		t.Fatal(err)
	}
	if err := recovered.freezeSplitLocked(); err != nil {
		t.Fatal(err)
	}
	if recovered.splitSession != "" {
		t.Fatal("disabled policy ignored")
	}
}
