// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/Irviodotnet/Irvio/internal/networkstate"
	"github.com/Irviodotnet/Irvio/internal/splittunnel"
)

func validateSplitProduction(c ProductionConfig, protected bool) error {
	if c.SplitJournal == nil {
		if c.SplitSessionID != "" || c.SplitDirectory != "" {
			return ErrInvalidConfig
		}
		return nil
	}
	if !protected || c.SelectedRouting != nil || !filepath.IsAbs(c.SplitDirectory) || c.ConnectCountry == "" && c.PrivateTarget == "" {
		return ErrInvalidConfig
	}
	state, err := c.SplitJournal.Snapshot()
	if err != nil {
		return err
	}
	if state.ID != c.SplitSessionID || !state.Policy.Enabled() {
		return ErrInvalidConfig
	}
	return nil
}

func (d *Daemon) prepareSelected(ctx context.Context, owner TransportLifecycle, state networkstate.State) (TransportLifecycle, error) {
	c := d.config.Production
	if c.SplitJournal == nil {
		return owner, nil
	}
	var selected atomic.Bool
	engine, err := splittunnel.NewEngine(ctx, c.SplitJournal, c.SplitSessionID, func(ctx context.Context, addresses []netip.Addr) error {
		if selected.Load() {
			return d.updateSplitProtection(ctx, addresses)
		}
		s := d.protection.Snapshot()
		if !s.State.Protected() {
			return ErrInvalidState
		}
		return d.protection.Reconcile(ctx, s.Generation)
	})
	if err != nil {
		return nil, err
	}
	routing, err := d.newPlatformSplitRouting(ctx, engine)
	if err != nil {
		engine.Close()
		return nil, err
	}
	d.selected, c.SelectedRouting = routing, routing
	wrapper := &splitTransport{TransportLifecycle: owner, routing: routing}
	if err := wrapper.Activate(ctx, state); err != nil {
		return nil, err
	}
	active, err := c.SplitJournal.Snapshot()
	if err != nil {
		return nil, err
	}
	if err := d.enableSplitProtection(ctx, active.Addresses); err != nil {
		return nil, err
	}
	selected.Store(true)
	return wrapper, nil
}

type splitTransport struct {
	TransportLifecycle
	mu       sync.Mutex
	routing  *splitSessionRouting
	prepared networkstate.Generation
}

func (t *splitTransport) Activate(ctx context.Context, state networkstate.State) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.TransportLifecycle.Activate(ctx, state); err != nil {
		return err
	}
	if t.prepared == state.Generation {
		return nil
	}
	current := t.Current()
	if current == nil {
		return ErrGenerationStale
	}
	plan := current.BindPlan()
	source := plan.IPv4
	if !source.IsValid() {
		source = plan.IPv6
	}
	binding, err := splitWANBinding(current.Snapshot(), source)
	if err != nil {
		return err
	}
	if err := t.routing.Prepare(ctx, binding); err != nil {
		return err
	}
	t.prepared = state.Generation
	return nil
}
