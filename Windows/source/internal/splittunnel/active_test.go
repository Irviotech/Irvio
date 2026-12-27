// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActiveJournalRecoveryAndSessionBinding(t *testing.T) {
	dir := storeDirectory(t)
	j, err := OpenActive(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if other, err := OpenActive(dir); err == nil {
		other.Close()
		t.Fatal("second writer accepted")
	}
	p, _ := NewPolicy(true, []string{"x.com"})
	active, err := j.Begin(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Begin(p); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	addresses := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2001:4860:4860::8888")}
	if err := j.Persist(context.Background(), active.ID, p.Digest(), addresses); err != nil {
		t.Fatal(err)
	}
	addresses[0] = netip.MustParseAddr("1.1.1.1")
	if err := j.Persist(context.Background(), active.ID, p.Digest(), addresses); !errors.Is(err, ErrStale) {
		t.Fatal("removed previous guard", err)
	}
	saved, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	if _, err := saved.Set(true, []string{"youtube.com"}); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = OpenActive(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	recovered, err := j.Snapshot()
	if err != nil || recovered.ID != active.ID || !recovered.Policy.Matches("x.com") || recovered.Policy.Matches("youtube.com") || len(recovered.Addresses) != 2 {
		t.Fatal(recovered, err)
	}
	recovered.Addresses[0] = netip.MustParseAddr("1.1.1.1")
	again, _ := j.Snapshot()
	if again.Addresses[0] != netip.MustParseAddr("8.8.8.8") {
		t.Fatal("mutable snapshot")
	}
	if err := j.Clear(strings.Repeat("0", 32)); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if err := j.Clear(active.ID); err != nil {
		t.Fatal(err)
	}
	newState, err := j.Begin(p)
	if err != nil || newState.ID == active.ID {
		t.Fatal(newState, err)
	}
	if err := j.Persist(context.Background(), active.ID, p.Digest(), addresses); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if err := j.Clear(newState.ID); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = OpenActive(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	state, err := j.Snapshot()
	if err != nil || state.ID != "" {
		t.Fatal(state, err)
	}
}

func TestActiveJournalStrictDecode(t *testing.T) {
	p, _ := NewPolicy(true, []string{"x.com"})
	policy, _ := encodePolicy(p)
	valid := activeRecord{1, strings.Repeat("a", 32), policy, []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	data, _ := json.Marshal(valid)
	if _, err := decodeActive(data); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		string(data) + " {}",
		strings.Replace(string(data), `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(string(data), `"version":1`, `"version":2`, 1),
		strings.Replace(string(data), `"version":1`, `"extra":1`, 1),
		strings.Replace(string(data), `"8.8.8.8"`, `"192.168.1.1"`, 1),
		strings.Replace(string(data), `"8.8.8.8"`, `"8.8.8.8","8.8.8.8"`, 1),
		strings.Replace(string(data), `"8.8.8.8"`, `"8.8.8.8","1.1.1.1"`, 1),
		strings.Replace(string(data), `"enabled":true`, `"enabled":false`, 1),
		strings.Replace(string(data), `"enabled":true`, `"enabled":true,"enabled":false`, 1),
		strings.Replace(string(data), strings.Repeat("a", 32), "wrong", 1),
		`{"version":1,"id":"","policy":null,"addresses":null}`,
	} {
		if _, err := decodeActive([]byte(raw)); err == nil {
			t.Fatal("accepted", raw)
		}
	}
}

func TestActiveJournalFailedWriteFencesRecovery(t *testing.T) {
	p, _ := NewPolicy(true, []string{"x.com"})
	j := &ActiveJournal{storage: failingStorage{}}
	if _, err := j.Begin(p); err == nil {
		t.Fatal("write succeeded")
	}
	if _, err := j.Snapshot(); !errors.Is(err, ErrNotReady) {
		t.Fatal(err)
	}
}

func TestActiveJournalRejectsCorruption(t *testing.T) {
	dir := storeDirectory(t)
	j, err := OpenActive(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := NewPolicy(false, nil)
	active, err := j.Begin(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Persist(context.Background(), active.ID, p.Digest(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = OpenActive(dir)
	if err != nil {
		t.Fatal("empty full policy did not reload", err)
	}
	j.Close()
	if err := os.WriteFile(filepath.Join(dir, ActiveFilename), []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	if j, err := OpenActive(dir); err == nil {
		j.Close()
		t.Fatal("corrupt journal reset silently")
	}
}

func TestEmptyDisabledPolicyReloads(t *testing.T) {
	dir := storeDirectory(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(false, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p, err := s.Snapshot(); err != nil || p.Enabled() {
		t.Fatal(p, err)
	}
}
