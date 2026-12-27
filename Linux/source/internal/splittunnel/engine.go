// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"net/netip"
	"sync"
)

type DestinationUpdate func(context.Context, []netip.Addr) error

// Engine joins active journal, DNS classification, protection and replaceable session routes.
type Engine struct {
	op      sync.Mutex
	backend *engineBackend
	session *Session
	handler *DNSHandler
	closed  bool
}

type engineBackend struct {
	journal  *ActiveJournal
	id       string
	protect  DestinationUpdate
	mu       sync.RWMutex
	route    DestinationUpdate
	exchange DNSExchange
}

func (b *engineBackend) Persist(ctx context.Context, digest string, addresses []netip.Addr) error {
	return b.journal.Persist(ctx, b.id, digest, addresses)
}
func (b *engineBackend) Protect(ctx context.Context, addresses []netip.Addr) error {
	return b.protect(ctx, addresses)
}
func (b *engineBackend) Route(ctx context.Context, addresses []netip.Addr) error {
	b.mu.RLock()
	route := b.route
	b.mu.RUnlock()
	if route == nil {
		return ErrNotReady
	}
	return route(ctx, addresses)
}
func (b *engineBackend) query(ctx context.Context, packet []byte, selected bool) ([]byte, error) {
	b.mu.RLock()
	exchange := b.exchange
	b.mu.RUnlock()
	if exchange == nil {
		return nil, ErrNotReady
	}
	return exchange(ctx, packet, selected)
}

// NewEngine restores guards immediately and never replaces the policy with saved preferences.
func NewEngine(ctx context.Context, journal *ActiveJournal, id string, protect DestinationUpdate) (*Engine, error) {
	if ctx == nil || journal == nil || protect == nil || id == "" {
		return nil, ErrInvalid
	}
	state, err := journal.Snapshot()
	if err != nil {
		return nil, err
	}
	if state.ID != id {
		return nil, ErrStale
	}
	b := &engineBackend{journal: journal, id: id, protect: protect}
	s, err := NewSession(state.Policy, b, MaxDestinations)
	if err != nil {
		return nil, err
	}
	if err := s.Restore(ctx, state.Policy.Digest(), state.Addresses); err != nil {
		return nil, err
	}
	h, err := NewDNSHandler(s, b.query)
	if err != nil {
		return nil, err
	}
	return &Engine{backend: b, session: s, handler: h}, nil
}

func (e *Engine) Handler() *DNSHandler { return e.handler }

// PrepareDirect fences selected queries while preparing ordinary DNS before tunnel readiness.
func (e *Engine) PrepareDirect(exchange DNSExchange) error {
	if exchange == nil {
		return ErrInvalid
	}
	e.op.Lock()
	defer e.op.Unlock()
	if e.closed {
		return ErrStale
	}
	e.session.Suspend()
	e.backend.mu.Lock()
	e.backend.route = nil
	e.backend.exchange = func(ctx context.Context, packet []byte, selected bool) ([]byte, error) {
		if selected {
			return nil, ErrNotReady
		}
		return exchange(ctx, packet, false)
	}
	e.backend.mu.Unlock()
	return nil
}

// EnsureDestinations installs infrastructure guards through the same durable ordering as DNS answers.
func (e *Engine) EnsureDestinations(ctx context.Context, addresses []netip.Addr) error {
	if ctx == nil {
		return ErrInvalid
	}
	e.op.Lock()
	defer e.op.Unlock()
	if e.closed {
		return ErrStale
	}
	token, err := e.session.Token()
	if err != nil {
		return err
	}
	return e.session.Commit(ctx, token, addresses)
}

// Bind is called after BIND/control readiness and before exposing CONNECTED to the client.
func (e *Engine) Bind(ctx context.Context, route DestinationUpdate, exchange DNSExchange) error {
	if ctx == nil || route == nil || exchange == nil {
		return ErrInvalid
	}
	e.op.Lock()
	defer e.op.Unlock()
	if e.closed {
		return ErrStale
	}
	e.session.Suspend()
	e.backend.mu.Lock()
	e.backend.route, e.backend.exchange = route, exchange
	e.backend.mu.Unlock()
	return e.session.Resume(ctx)
}

// Suspend leaves guards and direct DNS available while selected DNS returns SERVFAIL.
func (e *Engine) Suspend() {
	e.op.Lock()
	defer e.op.Unlock()
	if e.closed {
		return
	}
	e.session.Suspend()
	e.backend.mu.Lock()
	e.backend.route = nil
	e.backend.mu.Unlock()
}

// Close fences DNS work; the owner must restore OS DNS before closing listeners or removing guards.
func (e *Engine) Close() {
	e.op.Lock()
	defer e.op.Unlock()
	if e.closed {
		return
	}
	e.closed = true
	e.session.Close()
	e.backend.mu.Lock()
	e.backend.route = nil
	e.backend.exchange = nil
	e.backend.mu.Unlock()
}
