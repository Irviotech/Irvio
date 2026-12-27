// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package privateaccess

import (
	"context"
	"errors"
	"github.com/libp2p/go-libp2p/core/peer"
)

// HostAccess is independent of the admission revision so toggling it preserves Internet leases.
func (s *Store) HostAccess(client peer.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.failed {
		return false
	}
	for _, m := range s.state.Members {
		if m.PeerID == client.String() {
			return m.Allowed && m.AllowHostAccess
		}
	}
	return false
}

func (s *Store) SetHostAccess(client peer.ID, enabled bool) error {
	return s.update(func(state *State) error {
		for i := range state.Members {
			m := &state.Members[i]
			if m.PeerID == client.String() && m.Allowed {
				m.AllowHostAccess = enabled
				return nil
			}
		}
		return ErrDenied
	})
}

func (p *Policy) HostAccess(client peer.ID) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.closed && p.store.HostAccess(client)
}

// SetHostAccess serializes scope changes with admission; a failed update always falls back to denial.
func (p *Policy) SetHostAccess(ctx context.Context, client peer.ID, enabled bool, apply func() error) error {
	if ctx == nil || apply == nil {
		return ErrInvalid
	}
	if err := p.gate.Acquire(ctx, admissionSlots); err != nil {
		return err
	}
	defer p.gate.Release(admissionSlots)
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return ErrClosed
	}
	if err := p.store.SetHostAccess(client, enabled); err != nil {
		return errors.Join(err, apply())
	}
	if err := apply(); err != nil {
		return errors.Join(err, p.store.SetHostAccess(client, false), apply())
	}
	return nil
}
