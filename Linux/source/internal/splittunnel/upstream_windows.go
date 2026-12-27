// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CaptureDirectDNS includes DHCP-learned servers without converting them to static configuration.
func CaptureDirectDNS(ctx context.Context, binding DNSInterface) ([]netip.AddrPort, error) {
	return captureInterfaceDNS(ctx, binding, false)
}

// CaptureInterfaceDNS captures both families before replacing interface DNS settings.
func CaptureInterfaceDNS(ctx context.Context, binding DNSInterface) ([]netip.AddrPort, error) {
	return captureInterfaceDNS(ctx, binding, true)
}

func captureInterfaceDNS(ctx context.Context, binding DNSInterface, allFamilies bool) ([]netip.AddrPort, error) {
	if ctx == nil || !binding.valid() {
		return nil, ErrInvalid
	}
	owner, err := captureDNSBinding(binding)
	if err != nil {
		return nil, err
	}
	size := uint32(15 * 1024)
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if size < uint32(unsafe.Sizeof(windows.IpAdapterAddresses{})) || size > 16*1024*1024 {
			return nil, ErrCapacity
		}
		buffer := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		flags := uint32(windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		count := 0
		var addresses []netip.AddrPort
		for adapter := first; adapter != nil; adapter = adapter.Next {
			count++
			if count > 4096 {
				return nil, ErrCapacity
			}
			if adapter.Luid != owner.LUID || adapter.OperStatus != windows.IfOperStatusUp {
				continue
			}
			dnsCount := 0
			for server := adapter.FirstDnsServerAddress; server != nil; server = server.Next {
				dnsCount++
				if dnsCount > 64 {
					return nil, ErrCapacity
				}
				address, ok := netip.AddrFromSlice(server.Address.IP())
				if ok {
					addresses = append(addresses, netip.AddrPortFrom(address.Unmap(), 53))
				}
			}
		}
		runtime.KeepAlive(buffer)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		current, err := captureDNSBinding(binding)
		if err != nil {
			return nil, err
		}
		if current != owner {
			return nil, ErrStale
		}
		if !allFamilies {
			return uniqueDNSUpstreams(addresses, binding.Source)
		}
		seen := map[netip.AddrPort]bool{}
		var result []netip.AddrPort
		for _, address := range addresses {
			if !usableDNSUpstream(address.Addr(), address.Addr()) {
				return nil, ErrInvalid
			}
			if !seen[address] {
				seen[address] = true
				result = append(result, address)
			}
		}
		if len(result) > 8 {
			return nil, ErrCapacity
		}
		if len(result) == 0 {
			return nil, ErrNotReady
		}
		return result, nil
	}
	return nil, ErrNotReady
}
