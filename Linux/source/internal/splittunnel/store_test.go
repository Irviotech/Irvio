// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"errors"
	"os"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/productprofile"
)

func TestStorePersistenceAndSessionIsolation(t *testing.T) {
	dir := storeDirectory(t)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p, err := s.Snapshot(); err != nil || p.Enabled() {
		t.Fatal(p, err)
	}
	if other, err := Open(dir); err == nil {
		other.Close()
		t.Fatal("duplicate writer")
	}
	p, err := s.Set(true, []string{"x.com"})
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(p, &fakeGuard{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(true, []string{"youtube.com"}); err != nil {
		t.Fatal(err)
	}
	if !session.Policy().Matches("x.com") || session.Policy().Matches("youtube.com") {
		t.Fatal("live policy mutated")
	}
	if _, err := s.Set(true, []string{"https://bad.com"}); err == nil {
		t.Fatal("bad update accepted")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	loaded, err := s.Snapshot()
	if err != nil || !loaded.Matches("youtube.com") {
		t.Fatal(loaded, err)
	}
	if _, err := s.Set(false, loaded.Domains()); err != nil {
		t.Fatal(err)
	}
}

func TestStrictPolicyStorage(t *testing.T) {
	for _, data := range []string{
		`{"version":1,"enabled":true,"domains":["x.com"],"enabled":false}`,
		`{"version":2,"enabled":true,"domains":["x.com"]}`,
		`{"version":1,"enabled":null,"domains":["x.com"]}`,
		`{"version":1,"enabled":false,"domains":null}`,
		`{"version":1,"enabled":false,"domains":[],"extra":1}`,
		`{"version":1,"enabled":false,"domains":[]} {}`,
		`{"version":1,"enabled":false}`,
	} {
		if _, err := decodePolicy([]byte(data)); err == nil {
			t.Fatal(data)
		}
	}
}

type failingStorage struct{}

func (failingStorage) read() ([]byte, error) { return nil, errors.New("fail") }
func (failingStorage) write([]byte) error    { return errors.New("fail") }
func (failingStorage) close() error          { return nil }

func TestFailedStoreWriteCannotClaimSaved(t *testing.T) {
	p, _ := NewPolicy(false, nil)
	s := &Store{storage: failingStorage{}, policy: p}
	if _, err := s.Set(true, []string{"x.com"}); err == nil {
		t.Fatal("write succeeded")
	}
	if _, err := s.Snapshot(); !errors.Is(err, ErrNotReady) {
		t.Fatal(err)
	}
}

func TestDeleteProfileRemovesSplitPolicy(t *testing.T) {
	dir := storeDirectory(t)
	profile, err := productprofile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Set(true, []string{"x.com"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := profile.DeleteContents(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("profile residue: %v %v", entries, err)
	}
}
