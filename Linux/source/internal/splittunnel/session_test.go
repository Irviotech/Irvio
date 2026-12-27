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
	"reflect"
	"sync"
	"testing"
)

type fakeGuard struct {
	steps   []string
	fail    string
	journal []netip.Addr
}

func (b *fakeGuard) step(name string) error {
	b.steps = append(b.steps, name)
	if b.fail == name {
		return errors.New(name)
	}
	return nil
}
func (b *fakeGuard) Persist(_ context.Context, _ string, a []netip.Addr) error {
	if err := b.step("persist"); err != nil {
		return err
	}
	b.journal = append([]netip.Addr{}, a...)
	return nil
}
func (b *fakeGuard) Protect(context.Context, []netip.Addr) error { return b.step("protect") }
func (b *fakeGuard) Route(context.Context, []netip.Addr) error   { return b.step("route") }

func newFixture(t *testing.T) (*Session, *fakeGuard, uint64) {
	t.Helper()
	p, _ := NewPolicy(true, []string{"x.com"})
	b := &fakeGuard{}
	s, err := NewSession(p, b, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.steps = nil
	token, err := s.Token()
	if err != nil {
		t.Fatal(err)
	}
	return s, b, token
}

func TestCommitOrderAndGeneration(t *testing.T) {
	s, b, token := newFixture(t)
	a := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	if err := s.Commit(context.Background(), token, a); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.steps, []string{"persist", "protect", "route"}) {
		t.Fatal(b.steps)
	}
	if err := s.Commit(context.Background(), token, a); err != nil {
		t.Fatal(err)
	}
	if len(b.steps) != 3 {
		t.Fatal("duplicate answer rewrites native policy", b.steps)
	}
	s.Suspend()
	if _, err := s.Token(); !errors.Is(err, ErrNotReady) {
		t.Fatal(err)
	}
	if err := s.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(context.Background(), token, a); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if len(b.journal) != 1 {
		t.Fatal("lost previous guard")
	}
	s.Close()
	if err := s.Resume(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
}

func TestCommitFailureNeverPermitsResponse(t *testing.T) {
	for _, stage := range []string{"persist", "protect", "route"} {
		t.Run(stage, func(t *testing.T) {
			s, b, token := newFixture(t)
			b.fail = stage
			if err := s.Commit(context.Background(), token, []netip.Addr{netip.MustParseAddr("1.1.1.1")}); err == nil {
				t.Fatal("failure hidden")
			}
			if _, err := s.Token(); !errors.Is(err, ErrNotReady) {
				t.Fatal(err)
			}
		})
	}
}

func TestRejectRebindingAndCapacity(t *testing.T) {
	s, b, token := newFixture(t)
	for _, addr := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "::1", "fc00::1", "fe80::1", "::ffff:1.1.1.1", "64:ff9b::101:101", "2002:0101:0101::1"} {
		if err := s.Commit(context.Background(), token, []netip.Addr{netip.MustParseAddr(addr)}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", addr, err)
		}
	}
	if len(b.steps) != 0 {
		t.Fatal(b.steps)
	}
	addresses := []netip.Addr{}
	for i := byte(1); i <= 5; i++ {
		addresses = append(addresses, netip.AddrFrom4([4]byte{8, 8, 8, i}))
	}
	if err := s.Commit(context.Background(), token, addresses); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
}

func TestRestoreAndConcurrentCommits(t *testing.T) {
	s, b, token := newFixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Commit(context.Background(), token, []netip.Addr{netip.MustParseAddr("8.8.8.8")}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(b.journal) != 1 {
		t.Fatal(b.journal)
	}
	restored, _ := NewSession(s.Policy(), &fakeGuard{}, 4)
	if err := restored.Restore(context.Background(), "wrong-policy", b.journal); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := restored.Restore(context.Background(), s.Policy().Digest(), b.journal); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Token(); !errors.Is(err, ErrNotReady) {
		t.Fatal(err)
	}
}
