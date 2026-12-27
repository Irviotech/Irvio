// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import "net/netip"

func usableDNSUpstream(a netip.Addr, source netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == "" && a.Is4() == source.Is4()
}

func uniqueDNSUpstreams(addresses []netip.AddrPort, source netip.Addr) ([]netip.AddrPort, error) {
	seen := map[netip.AddrPort]bool{}
	result := make([]netip.AddrPort, 0, 8)
	for _, address := range addresses {
		if !usableDNSUpstream(address.Addr(), source) || address.Port() == 0 || seen[address] {
			continue
		}
		seen[address] = true
		result = append(result, address)
		if len(result) > 8 {
			return nil, ErrCapacity
		}
	}
	if len(result) == 0 {
		return nil, ErrNotReady
	}
	return result, nil
}
