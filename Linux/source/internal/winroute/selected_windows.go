// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package winroute

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

const MaxSelectedDestinations = 4096

// EnsureSelected retains exact host routes until teardown; persistent WFP guards must precede this call.
func (m *TunnelRoutes) EnsureSelected(ctx context.Context, addresses []netip.Addr) error {
	if ctx == nil || len(addresses) > MaxSelectedDestinations {
		return fmt.Errorf("invalid selected routes")
	}
	set := make(map[netip.Prefix]bool, len(addresses))
	for _, a := range addresses {
		if !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" {
			return fmt.Errorf("invalid selected route address")
		}
		set[netip.PrefixFrom(a, a.BitLen())] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return routeOperation(m.back, func() error { return m.ensureSelected(ctx, set) })
}

func (m *TunnelRoutes) ensureSelected(ctx context.Context, desired map[netip.Prefix]bool) error {
	if m.closed || m.dirty || len(m.state.Prefixes) > 0 && m.state.Version != 3 {
		return ErrRouteConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	luid, err := m.back.Resolve(m.id)
	if err != nil {
		return err
	}
	if err := m.back.Ready(luid); err != nil {
		return err
	}
	for _, prefix := range m.state.Prefixes {
		present, exact, err := m.back.Lookup(luid, prefix)
		if err != nil {
			return err
		}
		if !present || !exact {
			return ErrRouteConflict
		}
		delete(desired, prefix)
	}
	if len(desired) == 0 {
		return nil
	}
	if len(desired)+len(m.state.Prefixes) > MaxSelectedDestinations {
		return fmt.Errorf("selected route limit exceeded")
	}
	additions := make([]netip.Prefix, 0, len(desired))
	for prefix := range desired {
		present, _, err := m.back.Lookup(luid, prefix)
		if err != nil {
			return err
		}
		if present {
			return ErrRouteConflict
		}
		additions = append(additions, prefix)
	}
	slices.SortFunc(additions, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	previous := slices.Clone(m.state.Prefixes)
	all := append(slices.Clone(previous), additions...)
	next := routeRecord{Version: 3, Interface: m.id, Prefixes: all}
	if err := m.journal.Write(next); err != nil {
		return err
	}
	m.state = next
	for i, prefix := range additions {
		err = ctx.Err()
		if err == nil {
			err = m.back.Add(luid, prefix)
		}
		if err != nil {
			owned := append(slices.Clone(previous), additions[:i]...)
			m.state = routeRecord{Version: 1}
			if len(owned) > 0 {
				m.state = routeRecord{Version: 3, Interface: m.id, Prefixes: owned}
			}
			m.dirty = true
			if writeErr := m.journal.Write(m.state); writeErr != nil {
				return errors.Join(err, writeErr)
			}
			m.dirty = false
			return err
		}
	}
	for _, prefix := range all {
		present, exact, err := m.back.Lookup(luid, prefix)
		if err != nil {
			return err
		}
		if !present || !exact {
			return ErrRouteConflict
		}
	}
	return ctx.Err()
}
