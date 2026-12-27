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
)

// DNSInterface is an immutable source/interface pair for a single network generation.
type DNSInterface struct {
	Index  int
	Source netip.Addr
}

func (b DNSInterface) valid() bool {
	return b.Index > 0 && b.Source.IsGlobalUnicast() && !b.Source.Is4In6() && b.Source.Zone() == ""
}

func dialDNS(ctx context.Context, network string, endpoint netip.AddrPort, source netip.Addr, control func(string, string, syscall.RawConn) error) (net.Conn, error) {
	if ctx == nil || (network != "udp" && network != "tcp") || !endpoint.IsValid() || endpoint.Port() == 0 || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Is4In6() || endpoint.Addr().Zone() != "" || source.Is4() != endpoint.Addr().Is4() || control == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	family := "6"
	if source.Is4() {
		family = "4"
	}
	var local net.Addr = &net.UDPAddr{IP: net.IP(source.AsSlice())}
	if network == "tcp" {
		local = &net.TCPAddr{IP: net.IP(source.AsSlice())}
	}
	dialer := net.Dialer{LocalAddr: local, Control: control}
	return dialer.DialContext(ctx, network+family, endpoint.String())
}
