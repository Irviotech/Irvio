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

func (p *exitDataPlane) refreshHostAccess(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refreshHostAccessLocked(ctx)
}

func (p *exitDataPlane) refreshHostAccessLocked(ctx context.Context) error {
	if p.config.PrivateAccess == nil {
		return nil
	}
	f, ok := p.firewall.(interface {
		SetHostAccess(context.Context, netip.Addr, []netip.Addr) error
	})
	if !ok {
		return ErrInvalidConfig
	}
	var host netip.Addr
	for _, address := range p.config.TUNAddresses {
		if address.Addr().Is4() {
			host = address.Addr()
			break
		}
	}
	var sources []netip.Addr
	for _, resource := range p.resources {
		if !resource.revoking && resource.lease.ValidUntil.After(time.Now()) && p.config.PrivateAccess.HostAccess(resource.lease.ClientPeer) {
			sources = append(sources, resource.lease.IPv4.Addr())
		}
	}
	return f.SetHostAccess(ctx, host, sources)
}
