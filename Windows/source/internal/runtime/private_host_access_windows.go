// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"net/netip"
	"time"
)

func (p *windowsExitDataPlane) refreshHostAccess(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refreshHostAccessLocked(ctx)
}

func (p *windowsExitDataPlane) refreshHostAccessLocked(ctx context.Context) error {
	if p.config.PrivateAccess == nil {
		return nil
	}
	var sources []netip.Addr
	for _, r := range p.leases {
		if p.ready && r.ready && r.lease.ValidUntil.After(time.Now()) && p.config.PrivateAccess.HostAccess(r.lease.ClientPeer) {
			sources = append(sources, r.lease.IPv4.Addr())
		}
	}
	if p.device != nil {
		if err := p.device.setHostAccess(ctx, sources); err != nil {
			return err
		}
	} else if len(sources) != 0 {
		return ErrNotStarted
	}
	if p.active != nil {
		p.active.resources.Bridge().HostAccessBarrier()
	}
	return nil
}
