// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/Irviodotnet/Irvio/internal/killswitch"
	"github.com/Irviodotnet/Irvio/internal/splittunnel"
	"github.com/Irviodotnet/Irvio/internal/windns"
	"github.com/Irviodotnet/Irvio/internal/winfile"
	"github.com/Irviodotnet/Irvio/internal/winroute"
)

type splitDNSGrant func(context.Context, splittunnel.DNSInterface, []netip.AddrPort) (io.Closer, error)

type windowsSplitDNS struct {
	mu        sync.Mutex
	directory string
	tunName   string
	owner     *winfile.Directory
	managers  map[uint64]*windns.Manager
	grants    map[splittunnel.DNSInterface]io.Closer
	grant     splitDNSGrant
	closed    bool
}

func (d *windowsSplitDNS) manager(binding splittunnel.DNSInterface) (*windns.Manager, error) {
	owner, err := winroute.ForSource(binding.Source)
	if err != nil {
		return nil, err
	}
	if int(owner.Index) != binding.Index {
		return nil, ErrGenerationStale
	}
	if m := d.managers[owner.LUID]; m != nil {
		return m, nil
	}
	if len(d.managers) >= 32 {
		return nil, fmt.Errorf("too many split DNS interfaces")
	}
	m, err := windns.Open(owner.LUID, filepath.Join(d.directory, strconv.FormatUint(owner.LUID, 16)))
	if err != nil {
		return nil, err
	}
	d.managers[owner.LUID] = m
	return m, nil
}

func (d *windowsSplitDNS) capture(ctx context.Context, binding splittunnel.DNSInterface) ([]netip.AddrPort, error) {
	m, err := d.manager(binding)
	if err != nil {
		return nil, err
	}
	addresses, recovered, err := m.RecoveredUpstreams()
	if err != nil {
		return nil, err
	}
	if !recovered {
		return splittunnel.CaptureInterfaceDNS(ctx, binding)
	}
	var result []netip.AddrPort
	for _, a := range addresses {
		result = append(result, netip.AddrPortFrom(a, 53))
	}
	if len(result) == 0 {
		return nil, splittunnel.ErrNotReady
	}
	return result, nil
}

func (d *windowsSplitDNS) Capture(ctx context.Context, binding splittunnel.DNSInterface) ([]netip.AddrPort, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, ErrClosed
	}
	upstreams, err := d.capture(ctx, binding)
	if err != nil {
		return nil, err
	}
	var compatible []netip.AddrPort
	for _, upstream := range upstreams {
		if upstream.Addr().Is4() == binding.Source.Is4() {
			compatible = append(compatible, upstream)
		}
	}
	if len(compatible) == 0 {
		return nil, splittunnel.ErrNotReady
	}
	lease, err := d.grant(ctx, binding, compatible)
	if err != nil {
		return nil, errors.Join(err, closeOptional(lease))
	}
	if lease == nil {
		return nil, ErrInvalidConfig
	}
	if old := d.grants[binding]; old != nil {
		if err := old.Close(); err != nil {
			return nil, errors.Join(err, lease.Close())
		}
	}
	d.grants[binding] = lease
	return compatible, nil
}

func (d *windowsSplitDNS) Activate(ctx context.Context, primary splittunnel.DNSInterface) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	if len(interfaces) > 256 {
		return fmt.Errorf("too many interfaces for split DNS")
	}
	bindings := map[int]splittunnel.DNSInterface{primary.Index: primary}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Name == d.tunName || iface.Index == primary.Index {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return err
		}
		for _, a := range addresses {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().Is4In6() {
				continue
			}
			candidate := splittunnel.DNSInterface{Index: iface.Index, Source: prefix.Addr()}
			if old, ok := bindings[iface.Index]; !ok || (!old.Source.Is4() && candidate.Source.Is4()) {
				bindings[iface.Index] = candidate
			}
		}
	}
	type prepared struct {
		manager  *windns.Manager
		upstream []netip.Addr
	}
	var all []prepared
	for _, binding := range bindings {
		upstreams, err := d.capture(ctx, binding)
		if errors.Is(err, splittunnel.ErrNotReady) && binding.Index != primary.Index {
			continue
		}
		if err != nil {
			return err
		}
		m, err := d.manager(binding)
		if err != nil {
			return err
		}
		var addresses []netip.Addr
		for _, a := range upstreams {
			if a.Port() != 53 {
				return ErrInvalidConfig
			}
			addresses = append(addresses, a.Addr())
		}
		all = append(all, prepared{manager: m, upstream: addresses})
	}
	for _, entry := range all {
		if err := entry.manager.ApplyLocalResolverWithUpstreams(ctx, netip.MustParseAddr("127.0.0.55"), netip.IPv6Loopback(), entry.upstream); err != nil {
			return err
		}
	}
	return nil
}

func (d *windowsSplitDNS) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	var result error
	for id, m := range d.managers {
		result = errors.Join(result, m.Close())
		delete(d.managers, id)
	}
	entries, err := os.ReadDir(d.directory)
	if err != nil {
		return errors.Join(result, err)
	}
	if len(entries) > 64 {
		return errors.Join(result, fmt.Errorf("split DNS recovery directory exceeds limit"))
	}
	for _, entry := range entries {
		id, err := strconv.ParseUint(entry.Name(), 16, 64)
		if err != nil || id == 0 || strconv.FormatUint(id, 16) != entry.Name() {
			return errors.Join(result, fmt.Errorf("unexpected split DNS journal entry"))
		}
		if !entry.IsDir() {
			return errors.Join(result, fmt.Errorf("invalid split DNS journal directory"))
		}
		result = errors.Join(result, windns.Recover(context.Background(), filepath.Join(d.directory, entry.Name())))
	}
	if result != nil {
		return result
	}
	for binding, lease := range d.grants {
		if err := lease.Close(); err != nil {
			return err
		}
		delete(d.grants, binding)
	}
	if err := d.owner.Close(); err != nil {
		return err
	}
	d.closed = true
	return nil
}

func newWindowsSplitRouting(ctx context.Context, engine *splittunnel.Engine, directory, tunName string, dns []netip.Addr, grant splitDNSGrant) (SelectedSessionRouting, error) {
	if grant == nil {
		return nil, ErrInvalidConfig
	}
	owner, err := winfile.OpenDirectory(directory, true)
	if err != nil {
		return nil, err
	}
	d := &windowsSplitDNS{directory: directory, tunName: tunName, owner: owner, grant: grant, managers: map[uint64]*windns.Manager{}, grants: map[splittunnel.DNSInterface]io.Closer{}}
	routing, err := newSplitSessionRouting(ctx, engine, d, tunName, dns, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.55:53"), netip.MustParseAddrPort("[::1]:53")})
	if err != nil {
		return nil, errors.Join(err, owner.Close())
	}
	return routing, nil
}

func (d *Daemon) newPlatformSplitRouting(ctx context.Context, engine *splittunnel.Engine) (*splitSessionRouting, error) {
	c := d.config.Production
	grant := func(ctx context.Context, binding splittunnel.DNSInterface, upstreams []netip.AddrPort) (io.Closer, error) {
		p := &d.platform
		p.mu.RLock()
		defer p.mu.RUnlock()
		if p.closing || p.migrating || p.underlay == nil {
			return nil, ErrGenerationStale
		}
		owner, err := winroute.ForSource(binding.Source)
		if err != nil {
			return nil, err
		}
		if int(owner.Index) != binding.Index || !transportSocketMatchesSnapshot(p.state.Snapshot, owner) {
			return nil, ErrGenerationStale
		}
		grants := &runtimeCore{}
		for _, target := range upstreams {
			for _, protocol := range []uint8{6, 17} {
				lease, err := p.underlay.Acquire(ctx, uint64(p.state.Generation), killswitch.WindowsBypass{Interface: owner.LUID, Source: owner.Source, Remote: target, Protocol: protocol})
				if err != nil {
					return nil, errors.Join(err, grants.Close())
				}
				grants.values = append(grants.values, lease)
			}
		}
		return grants, nil
	}
	r, err := newWindowsSplitRouting(ctx, engine, filepath.Join(c.SplitDirectory, "split-dns"), c.TUNName, c.TunnelDNSServers, grant)
	if err != nil {
		return nil, err
	}
	return r.(*splitSessionRouting), nil
}

func (d *Daemon) enableSplitProtection(ctx context.Context, addresses []netip.Addr) error {
	if d.platform.updater == nil {
		return ErrInvalidState
	}
	return d.platform.updater.EnableSelected(ctx, addresses)
}

func (d *Daemon) updateSplitProtection(ctx context.Context, addresses []netip.Addr) error {
	if d.platform.updater == nil {
		return ErrInvalidState
	}
	return d.platform.updater.UpdateSelectedDestinations(ctx, addresses)
}

func RecoverSplitResources(ctx context.Context, directory, _ string) error {
	path := filepath.Join(directory, "split-dns")
	entries, err := os.ReadDir(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	owner, err := winfile.OpenDirectory(path, false)
	if err != nil {
		return err
	}
	defer owner.Close()
	if len(entries) > 64 {
		return ErrInvalidConfig
	}
	for _, entry := range entries {
		id, err := strconv.ParseUint(entry.Name(), 16, 64)
		if err != nil || id == 0 || strconv.FormatUint(id, 16) != entry.Name() || !entry.IsDir() {
			return ErrInvalidConfig
		}
		if err := windns.Recover(ctx, filepath.Join(path, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}
