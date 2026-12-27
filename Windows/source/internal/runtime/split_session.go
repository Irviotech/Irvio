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
	"slices"
	"sync"
	"time"

	"github.com/Irviodotnet/Irvio/internal/networkstate"
	"github.com/Irviodotnet/Irvio/internal/splittunnel"
)

type splitDNSOwner interface {
	Capture(context.Context, splittunnel.DNSInterface) ([]netip.AddrPort, error)
	Activate(context.Context, splittunnel.DNSInterface) error
	Close() error
}

type splitSessionRouting struct {
	mu        sync.Mutex
	engine    *splittunnel.Engine
	owner     splitDNSOwner
	listeners []*splittunnel.Server
	tunName   string
	dns       []netip.Addr
	token     uint64
	closed    bool
}

func newSplitSessionRouting(ctx context.Context, engine *splittunnel.Engine, owner splitDNSOwner, tunName string, dns []netip.Addr, listen []netip.AddrPort) (*splitSessionRouting, error) {
	if ctx == nil || engine == nil || owner == nil || tunName == "" || len(dns) == 0 || len(listen) == 0 {
		return nil, ErrInvalidConfig
	}
	for _, a := range dns {
		if !splittunnel.PublicDestination(a) {
			return nil, fmt.Errorf("split tunnel DNS requires a public resolver: %w", ErrInvalidConfig)
		}
	}
	s := &splitSessionRouting{engine: engine, owner: owner, tunName: tunName, dns: slices.Clone(dns)}
	for _, address := range listen {
		server, err := splittunnel.ListenDNS(ctx, address, engine.Handler(), 64, 5*time.Second)
		if err != nil {
			for _, started := range s.listeners {
				_ = started.Close()
			}
			return nil, err
		}
		s.listeners = append(s.listeners, server)
	}
	return s, nil
}

func splitWANBinding(snapshot networkstate.Snapshot, source netip.Addr) (splittunnel.DNSInterface, error) {
	if !source.IsValid() {
		return splittunnel.DNSInterface{}, ErrInvalidConfig
	}
	var result splittunnel.DNSInterface
	for _, link := range snapshot.Links {
		if !link.Up {
			continue
		}
		for _, address := range link.Addresses {
			if address.Addr() != source {
				continue
			}
			if result.Index != 0 && result.Index != link.Index {
				return splittunnel.DNSInterface{}, ErrInvalidConfig
			}
			result = splittunnel.DNSInterface{Index: link.Index, Source: source}
		}
	}
	if result.Index == 0 {
		return result, splittunnel.ErrNotReady
	}
	return result, nil
}

// Prepare installs the DNS proxy under full protection before selected-only policy is enabled.
func (s *splitSessionRouting) Prepare(ctx context.Context, direct splittunnel.DNSInterface) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.token == ^uint64(0) {
		return ErrClosed
	}
	s.engine.Suspend()
	s.token++
	upstreams, err := s.owner.Capture(ctx, direct)
	if err != nil {
		return err
	}
	if len(upstreams) == 0 {
		return splittunnel.ErrNotReady
	}
	dial, err := splittunnel.NewPinnedDirectDNSDial(direct)
	if err != nil {
		return err
	}
	exchange, err := splittunnel.NewDNSExchange(dial, upstreams[0], upstreams[0], 4*time.Second)
	if err != nil {
		return err
	}
	if err := s.engine.PrepareDirect(exchange); err != nil {
		return err
	}
	return s.owner.Activate(ctx, direct)
}

func (s *splitSessionRouting) Activate(ctx context.Context, routes SelectedDestinationRoutes, request InstallRequest) (_ io.Closer, resultErr error) {
	if ctx == nil || routes == nil || request.Transport == nil {
		return nil, ErrInvalidConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.token == ^uint64(0) {
		return nil, ErrClosed
	}
	s.engine.Suspend()
	s.token++
	defer func() {
		if resultErr != nil {
			s.engine.Suspend()
		}
	}()
	plan := request.Transport.BindPlan()
	source := plan.IPv4
	if !source.IsValid() {
		source = plan.IPv6
	}
	direct, err := splitWANBinding(request.Transport.Snapshot(), source)
	if err != nil {
		return nil, err
	}
	upstreams, err := s.owner.Capture(ctx, direct)
	if err != nil {
		return nil, fmt.Errorf("capture split WAN DNS: %w", err)
	}
	if len(upstreams) == 0 {
		return nil, splittunnel.ErrNotReady
	}
	var dnsIP, tunnelSource netip.Addr
	for _, a := range s.dns {
		if a.Is4() && request.Lease.IPv4.IsValid() {
			dnsIP, tunnelSource = a, request.Lease.IPv4.Addr()
			break
		}
		if a.Is6() && request.Lease.IPv6.IsValid() {
			dnsIP, tunnelSource = a, request.Lease.IPv6.Addr()
			break
		}
	}
	if !dnsIP.IsValid() {
		return nil, fmt.Errorf("split DNS has no supported tunnel family: %w", ErrInvalidConfig)
	}
	iface, err := net.InterfaceByName(s.tunName)
	if err != nil {
		return nil, err
	}
	tunnel := splittunnel.DNSInterface{Index: iface.Index, Source: tunnelSource}
	dial, err := splittunnel.NewPinnedDNSDial(direct, tunnel)
	if err != nil {
		return nil, err
	}
	exchange, err := splittunnel.NewDNSExchange(dial, upstreams[0], netip.AddrPortFrom(dnsIP, 53), 4*time.Second)
	if err != nil {
		return nil, err
	}
	if err := s.engine.Bind(ctx, routes.EnsureSelected, exchange); err != nil {
		return nil, err
	}
	if err := s.engine.EnsureDestinations(ctx, []netip.Addr{dnsIP}); err != nil {
		return nil, err
	}
	if request.TunnelControlEndpoint.IsValid() {
		if err := routes.EnsureSelected(ctx, []netip.Addr{request.TunnelControlEndpoint.Addr()}); err != nil {
			return nil, err
		}
	}
	if err := s.owner.Activate(ctx, direct); err != nil {
		return nil, fmt.Errorf("activate split system DNS: %w", err)
	}
	if err := s.engine.PrimeListed(ctx, request.Lease.IPv4.IsValid(), request.Lease.IPv6.IsValid()); err != nil {
		return nil, fmt.Errorf("prime split routes: %w", err)
	}
	return &splitSessionLease{owner: s, token: s.token}, nil
}

type splitSessionLease struct {
	owner *splitSessionRouting
	token uint64
}

func (l *splitSessionLease) Close() error {
	l.owner.mu.Lock()
	defer l.owner.mu.Unlock()
	if l.owner.token == l.token && !l.owner.closed {
		l.owner.engine.Suspend()
		l.owner.token++
	}
	return nil
}

func (s *splitSessionRouting) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.engine.Suspend()
	if err := s.owner.Close(); err != nil {
		return err
	}
	var result error
	for _, listener := range s.listeners {
		result = errors.Join(result, listener.Close())
	}
	if result != nil {
		return result
	}
	s.engine.Close()
	s.closed = true
	return nil
}
