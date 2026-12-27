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
	"strconv"

	"github.com/Irviodotnet/Irvio/internal/hostaccess"
	"github.com/Irviodotnet/Irvio/internal/winfile"
	"github.com/Irviodotnet/Irvio/internal/winfirewall"
)

// setHostAccess publishes only exact authenticated client addresses, never the client pool.
func (d *windowsExitDevice) setHostAccess(ctx context.Context, sources []netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing || d.tun == nil {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(sources) != 0 {
		directory, err := winfile.OpenDirectory(d.hostDirectory, true)
		if err != nil {
			return err
		}
		if err := directory.Close(); err != nil {
			return err
		}
	}
	wanted := make(map[netip.AddrPort]bool)
	for _, source := range sources {
		if !source.Is4() || source == d.grant.Local.Addr() || !d.grant.Clients.Contains(source) {
			return ErrInvalidConfig
		}
		for _, port := range hostaccess.Ports() {
			wanted[netip.AddrPortFrom(source, port)] = true
		}
	}
	for key, rule := range d.hostServices {
		if !wanted[key] {
			if err := rule.Close(); err != nil {
				return err
			}
			delete(d.hostServices, key)
		}
	}
	grant := d.grant
	grant.HostClients = append([]netip.Addr(nil), sources...)
	if d.policy != nil {
		if err := d.policy.UpdateExitControl(ctx, &grant); err != nil {
			return err
		}
	}
	d.grant = grant
	for key := range wanted {
		rule := d.hostServices[key]
		if rule == nil {
			path := filepath.Join(d.hostDirectory, key.Addr().String()+"-"+strconv.Itoa(int(key.Port())))
			var err error
			rule, err = winfirewall.OpenOwnedHostService(path, d.tun.LUID(), netip.AddrPortFrom(d.grant.Local.Addr(), key.Port()), key.Addr())
			if err != nil {
				return err
			}
			d.hostServices[key] = rule
		}
		if err := rule.Install(); err != nil {
			return err
		}
	}
	return nil
}
