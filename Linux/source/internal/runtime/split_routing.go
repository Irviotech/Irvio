// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
)

type SelectedDestinationRoutes interface {
	EnsureSelected(context.Context, []netip.Addr) error
}

// SelectedSessionRouting binds DNS readiness to the promoted client route owner, never to downstream forwarding.
type SelectedSessionRouting interface {
	Activate(context.Context, SelectedDestinationRoutes, InstallRequest) (io.Closer, error)
	Close() error
}

type selectedSessionInstaller struct {
	base     SessionInstaller
	selected SelectedSessionRouting
}

func (s selectedSessionInstaller) Install(ctx context.Context, r InstallRequest) (io.Closer, error) {
	if r.SelectedRouting != nil {
		return nil, ErrInvalidConfig
	}
	r.SelectedRouting = s.selected
	return s.base.Install(ctx, r)
}

func wrapSelectedRouting(base SessionInstaller, network NetworkReconciler, selected SelectedSessionRouting) (SessionInstaller, NetworkReconciler, io.Closer, error) {
	if base == nil || selected == nil {
		return nil, nil, nil, ErrInvalidConfig
	}
	return selectedSessionInstaller{base: base, selected: selected}, network, selected, nil
}

type selectedRouteLease struct {
	mu       sync.Mutex
	selected io.Closer
	routes   io.Closer
}

// Close fences selected DNS before routes can disappear; failed cleanup remains retryable.
func (r *selectedRouteLease) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.selected != nil {
		if err := r.selected.Close(); err != nil {
			return err
		}
		r.selected = nil
	}
	if r.routes != nil {
		if err := r.routes.Close(); err != nil {
			return err
		}
		r.routes = nil
	}
	return nil
}

func activateSelectedRoutes(ctx context.Context, selected SelectedSessionRouting, routes SelectedDestinationRoutes, request InstallRequest) (io.Closer, error) {
	lease, err := selected.Activate(ctx, routes, request)
	if err != nil {
		return nil, errors.Join(err, closeOptional(lease))
	}
	if lease == nil {
		return nil, ErrInvalidConfig
	}
	return lease, nil
}
