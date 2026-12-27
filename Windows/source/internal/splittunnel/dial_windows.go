// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"net"
	"net/netip"

	"github.com/Irviodotnet/Irvio/internal/winroute"
)

func captureDNSBinding(b DNSInterface) (winroute.Binding, error) {
	if !b.valid() {
		return winroute.Binding{}, ErrInvalid
	}
	bound, err := winroute.ForSource(b.Source)
	if err != nil {
		return winroute.Binding{}, err
	}
	if int(bound.Index) != b.Index {
		return winroute.Binding{}, ErrStale
	}
	return bound, nil
}

// NewPinnedDirectDNSDial supports ordinary DNS during recovery without a tunnel fallback.
func NewPinnedDirectDNSDial(direct DNSInterface) (PinnedDial, error) {
	wan, err := captureDNSBinding(direct)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network string, target netip.AddrPort, selected bool) (net.Conn, error) {
		if selected {
			return nil, ErrNotReady
		}
		conn, err := dialDNS(ctx, network, target, wan.Source, wan.Control)
		if err != nil {
			return nil, err
		}
		current, err := winroute.ForSource(wan.Source)
		if err != nil || current != wan {
			conn.Close()
			if err != nil {
				return nil, err
			}
			return nil, ErrStale
		}
		return conn, nil
	}, nil
}

// NewPinnedDNSDial pins both source and LUID; WFP grants remain owned by the runtime.
func NewPinnedDNSDial(direct, tunnel DNSInterface) (PinnedDial, error) {
	if direct.Index == tunnel.Index {
		return nil, ErrInvalid
	}
	wan, err := captureDNSBinding(direct)
	if err != nil {
		return nil, err
	}
	vpn, err := captureDNSBinding(tunnel)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network string, target netip.AddrPort, selected bool) (net.Conn, error) {
		binding := wan
		if selected {
			binding = vpn
		}
		conn, err := dialDNS(ctx, network, target, binding.Source, binding.Control)
		if err != nil {
			return nil, err
		}
		current, err := winroute.ForSource(binding.Source)
		if err != nil || current != binding {
			conn.Close()
			if err != nil {
				return nil, err
			}
			return nil, ErrStale
		}
		return conn, nil
	}, nil
}
