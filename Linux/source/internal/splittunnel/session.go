// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"net/netip"
	"slices"
	"sync"
)

// GuardBackend must leave previous protection intact when any operation fails.
type GuardBackend interface {
	Persist(context.Context, string, []netip.Addr) error
	Protect(context.Context, []netip.Addr) error
	Route(context.Context, []netip.Addr) error
}

// Session retains guards until explicit teardown, including expired DNS addresses.
type Session struct {
	mu         sync.Mutex
	policy     Policy
	backend    GuardBackend
	generation uint64
	ready      bool
	closed     bool
	limit      int
	addresses  map[netip.Addr]struct{}
}

func NewSession(policy Policy, backend GuardBackend, limit int) (*Session, error) {
	if !policy.Enabled() || policy.Digest() == "" || backend == nil || limit < 1 || limit > MaxDestinations {
		return nil, ErrInvalid
	}
	return &Session{policy: policy, backend: backend, limit: limit, generation: 1, addresses: make(map[netip.Addr]struct{})}, nil
}

func (s *Session) Policy() Policy { return s.policy }

func (s *Session) Token() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, ErrStale
	}
	if !s.ready {
		return 0, ErrNotReady
	}
	return s.generation, nil
}

// Suspend fences in-flight DNS responses without removing kernel protection.
func (s *Session) Suspend() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = false
	if s.generation == ^uint64(0) {
		s.closed = true
	} else {
		s.generation++
	}
}

// Resume re-establishes every retained guard before permitting new DNS answers.
func (s *Session) Resume(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrStale
	}
	s.ready = false
	addresses := s.snapshot()
	if err := s.backend.Protect(ctx, addresses); err != nil {
		return err
	}
	if err := s.backend.Route(ctx, addresses); err != nil {
		return err
	}
	s.ready = true
	return nil
}

// Commit serializes journal, firewall and routes before a DNS answer can be returned.
func (s *Session) Commit(ctx context.Context, generation uint64, addresses []netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || generation != s.generation {
		return ErrStale
	}
	if !s.ready {
		return ErrNotReady
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(addresses) > s.limit {
		return ErrCapacity
	}
	union := make(map[netip.Addr]struct{}, len(s.addresses))
	for address := range s.addresses {
		union[address] = struct{}{}
	}
	for _, address := range addresses {
		if !PublicDestination(address) {
			return ErrInvalid
		}
		union[address] = struct{}{}
	}
	if len(union) > s.limit {
		return ErrCapacity
	}
	if len(union) == len(s.addresses) {
		return ctx.Err()
	}
	desired := sortedAddresses(union)
	if err := s.backend.Persist(ctx, s.policy.Digest(), desired); err != nil {
		s.ready = false
		return err
	}
	s.addresses = union
	if err := s.backend.Protect(ctx, desired); err != nil {
		s.ready = false
		return err
	}
	if err := s.backend.Route(ctx, desired); err != nil {
		s.ready = false
		return err
	}
	return ctx.Err()
}

// Restore accepts only the active policy's journal, never a newer saved preference.
func (s *Session) Restore(ctx context.Context, digest string, addresses []netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ready || len(s.addresses) != 0 {
		return ErrStale
	}
	if digest != s.policy.Digest() || len(addresses) > s.limit {
		return ErrInvalid
	}
	for _, a := range addresses {
		if !PublicDestination(a) {
			return ErrInvalid
		}
	}
	for _, a := range addresses {
		s.addresses[a] = struct{}{}
	}
	return s.backend.Protect(ctx, s.snapshot())
}

func (s *Session) Close()                 { s.mu.Lock(); defer s.mu.Unlock(); s.closed = true; s.ready = false }
func (s *Session) snapshot() []netip.Addr { return sortedAddresses(s.addresses) }

func sortedAddresses(set map[netip.Addr]struct{}) []netip.Addr {
	list := make([]netip.Addr, 0, len(set))
	for a := range set {
		list = append(list, a)
	}
	slices.SortFunc(list, func(a, b netip.Addr) int { return a.Compare(b) })
	return list
}

var restricted = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

func PublicDestination(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() || a.Zone() != "" {
		return false
	}
	if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
		return false
	}
	for _, prefix := range restricted {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}
