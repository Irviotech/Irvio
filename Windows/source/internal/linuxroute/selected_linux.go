// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package linuxroute

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const MaxSelectedDestinations = 4096

// EnsureSelected adds retained host routes; callers must install persistent WAN guards first.
func (m *Manager) EnsureSelected(ctx context.Context, addresses []netip.Addr) error {
	if ctx == nil || len(addresses) > MaxSelectedDestinations {
		return ErrInvalidConfig
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !m.config.SelectedOnly {
		return ErrInvalidConfig
	}
	desired := make(map[string]netlink.Route, len(addresses))
	for _, address := range addresses {
		if !address.IsGlobalUnicast() || address.Is4In6() || address.Zone() != "" {
			return ErrInvalidConfig
		}
		if address.Is4() && !m.config.ProtectIPv4 && !m.config.RejectIPv4 || address.Is6() && !m.config.ProtectIPv6 && !m.config.RejectIPv6 {
			return ErrInvalidConfig
		}
		route := m.selectedRoute(address)
		desired[routeDestination(route)] = route
	}
	owned := make(map[string]netlink.Route)
	for _, route := range m.routes {
		if route.Table == m.config.OutTable {
			owned[routeDestination(route)] = route
		}
	}
	if len(owned)+len(desired) > 2*MaxSelectedDestinations {
		return ErrInvalidConfig
	}
	union := len(owned)
	for key := range desired {
		if _, ok := owned[key]; !ok {
			union++
		}
	}
	if union > MaxSelectedDestinations {
		return ErrInvalidConfig
	}
	actual, err := m.back.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: m.config.OutTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	for key, route := range owned {
		found := false
		for _, current := range actual {
			if routeDestination(current) == key {
				if !sameSelectedRoute(current, route) {
					return fmt.Errorf("selected route changed: %s", key)
				}
				found = true
			}
		}
		if !found {
			return fmt.Errorf("selected route disappeared: %s", key)
		}
	}
	for key, route := range desired {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, exists := owned[key]; exists {
			continue
		}
		for _, current := range actual {
			if routeDestination(current) == key {
				return fmt.Errorf("unowned selected route: %s", key)
			}
		}
		candidate := route
		if err := m.back.RouteAdd(&candidate); err != nil {
			return err
		}
		m.routes = append(m.routes, candidate)
	}
	return ctx.Err()
}

func (m *Manager) selectedRoute(address netip.Addr) netlink.Route {
	family, source, reject := netlink.FAMILY_V6, m.config.TunnelIPv6Source, m.config.RejectIPv6
	if address.Is4() {
		family, source, reject = netlink.FAMILY_V4, m.config.TunnelIPv4Source, m.config.RejectIPv4
	}
	r := netlink.Route{Dst: prefixIPNet(netip.PrefixFrom(address, address.BitLen())), Table: m.config.OutTable, Protocol: netlink.RouteProtocol(IrvioRoutingProtocol), Family: family, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK, LinkIndex: m.config.TUNIndex, Src: addrIP(source)}
	if reject {
		r.Type, r.Scope, r.LinkIndex, r.Src = unix.RTN_UNREACHABLE, netlink.SCOPE_UNIVERSE, 0, nil
	}
	return r
}

func sameSelectedRoute(a, b netlink.Route) bool {
	// Linux attributes device-less IPv6 reject routes to the namespace loopback (ifindex 1).
	if b.Family == netlink.FAMILY_V6 && b.Type == unix.RTN_UNREACHABLE && b.LinkIndex == 0 && a.LinkIndex == 1 {
		a.LinkIndex = 0
	}
	return routeDestination(a) == routeDestination(b) && a.Table == b.Table && a.LinkIndex == b.LinkIndex && a.Protocol == b.Protocol && a.Type == b.Type && a.Scope == b.Scope && a.Src.Equal(b.Src) && a.Gw.Equal(b.Gw)
}
