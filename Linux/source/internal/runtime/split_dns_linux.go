// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"errors"
	"github.com/vishvananda/netlink"
	"net/netip"

	"github.com/Irviodotnet/Irvio/internal/splittunnel"
)

type linuxSplitDNS struct {
	link *splittunnel.LinuxResolverLink
}

func (d *linuxSplitDNS) Capture(ctx context.Context, binding splittunnel.DNSInterface) ([]netip.AddrPort, error) {
	return splittunnel.CaptureDirectDNS(ctx, binding)
}
func (d *linuxSplitDNS) Activate(ctx context.Context, _ splittunnel.DNSInterface) error {
	return d.link.Activate(ctx)
}
func (d *linuxSplitDNS) Close() error { return d.link.Close() }

func newLinuxSplitRouting(ctx context.Context, engine *splittunnel.Engine, sessionID, tunName string, dns []netip.Addr) (SelectedSessionRouting, error) {
	link, err := splittunnel.OpenLinuxResolverLink(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	routing, err := newSplitSessionRouting(ctx, engine, &linuxSplitDNS{link: link}, tunName, dns, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.55:53")})
	if err != nil {
		return nil, err
	}
	return routing, nil
}

func (d *Daemon) newPlatformSplitRouting(ctx context.Context, engine *splittunnel.Engine) (*splitSessionRouting, error) {
	c := d.config.Production
	r, err := newLinuxSplitRouting(ctx, engine, c.SplitSessionID, c.TUNName, c.TunnelDNSServers)
	if err != nil {
		return nil, err
	}
	return r.(*splitSessionRouting), nil
}

func (d *Daemon) enableSplitProtection(ctx context.Context, addresses []netip.Addr) error {
	return d.protection.EnableSelected(ctx, addresses)
}

func (d *Daemon) updateSplitProtection(ctx context.Context, addresses []netip.Addr) error {
	return d.protection.UpdateSelectedDestinations(ctx, addresses)
}

func RecoverSplitResources(ctx context.Context, _ string, id string) error {
	if id == "" {
		return nil
	}
	if _, err := netlink.LinkByName("irviodns0"); err != nil {
		var absent netlink.LinkNotFoundError
		if errors.As(err, &absent) {
			return nil
		}
		return err
	}
	link, err := splittunnel.OpenLinuxResolverLink(ctx, id)
	if err != nil {
		return err
	}
	return link.Close()
}
