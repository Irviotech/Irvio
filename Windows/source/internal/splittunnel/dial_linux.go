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
	"syscall"

	"github.com/Irviodotnet/Irvio/internal/linuxroute"
	"golang.org/x/sys/unix"
)

type dnsBinding struct {
	DNSInterface
	name string
	mark uint32
}

// NewPinnedDirectDNSDial supports ordinary DNS during recovery without a tunnel fallback.
func NewPinnedDirectDNSDial(direct DNSInterface) (PinnedDial, error) {
	wan, err := captureDNSBinding(direct, true)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network string, target netip.AddrPort, selected bool) (net.Conn, error) {
		if selected {
			return nil, ErrNotReady
		}
		conn, err := dialDNS(ctx, network, target, wan.Source, wan.control)
		if err != nil {
			return nil, err
		}
		if err := wan.validate(); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}, nil
}

func captureDNSBinding(b DNSInterface, direct bool) (dnsBinding, error) {
	if !b.valid() {
		return dnsBinding{}, ErrInvalid
	}
	iface, err := net.InterfaceByIndex(b.Index)
	if err != nil {
		return dnsBinding{}, err
	}
	bound := dnsBinding{DNSInterface: b, name: iface.Name}
	if direct {
		bound.mark = linuxroute.IrvioBypassMark
	}
	return bound, bound.validate()
}

func (b dnsBinding) validate() error {
	iface, err := net.InterfaceByIndex(b.Index)
	if err != nil {
		return err
	}
	if iface.Name != b.name || iface.Flags&net.FlagUp == 0 {
		return ErrStale
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return err
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr() == b.Source {
			return nil
		}
	}
	return ErrStale
}

func (b dnsBinding) control(_, _ string, raw syscall.RawConn) error {
	if err := b.validate(); err != nil {
		return err
	}
	var setErr error
	err := raw.Control(func(fd uintptr) {
		setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(b.mark))
		if setErr == nil {
			setErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, b.name)
		}
	})
	if err != nil {
		return err
	}
	if setErr != nil {
		return setErr
	}
	return b.validate()
}

// NewPinnedDNSDial never retries a tunnel query through the physical interface.
func NewPinnedDNSDial(direct, tunnel DNSInterface) (PinnedDial, error) {
	if direct.Index == tunnel.Index {
		return nil, ErrInvalid
	}
	wan, err := captureDNSBinding(direct, true)
	if err != nil {
		return nil, err
	}
	vpn, err := captureDNSBinding(tunnel, false)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network string, target netip.AddrPort, selected bool) (net.Conn, error) {
		binding := wan
		if selected {
			binding = vpn
		}
		conn, err := dialDNS(ctx, network, target, binding.Source, binding.control)
		if err != nil {
			return nil, err
		}
		if err := binding.validate(); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}, nil
}
