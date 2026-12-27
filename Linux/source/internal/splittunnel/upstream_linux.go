// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"time"
)

const maxDNSInventory = 256 * 1024

type dnsInventoryBuffer struct{ bytes.Buffer }

func (b *dnsInventoryBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxDNSInventory {
		return 0, ErrCapacity
	}
	return b.Buffer.Write(p)
}

type resolvedDNSLink struct {
	Index   int `json:"ifindex"`
	Servers []struct {
		Address []byte `json:"address"`
		Text    string `json:"addressString"`
		Port    uint16 `json:"port"`
		Index   int    `json:"ifindex"`
	} `json:"servers"`
}

// CaptureDirectDNS reads configured/DHCP resolvers before the local proxy replaces system DNS.
func CaptureDirectDNS(ctx context.Context, binding DNSInterface) ([]netip.AddrPort, error) {
	if ctx == nil || !binding.valid() {
		return nil, ErrInvalid
	}
	if _, err := captureDNSBinding(binding, true); err != nil {
		return nil, err
	}
	operation, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(operation, "/usr/bin/resolvectl", "--json=short", "dns")
	var output dnsInventoryBuffer
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("read WAN DNS configuration: %w", err)
	}
	return parseResolvedUpstreams(output.Bytes(), binding)
}

func parseResolvedUpstreams(data []byte, binding DNSInterface) ([]netip.AddrPort, error) {
	if len(data) > maxDNSInventory || !binding.valid() {
		return nil, ErrInvalid
	}
	var links []resolvedDNSLink
	if err := json.Unmarshal(data, &links); err != nil {
		return nil, err
	}
	if len(links) > 4096 {
		return nil, ErrCapacity
	}
	var specific, global []netip.AddrPort
	for _, link := range links {
		if link.Index != 0 && link.Index != binding.Index {
			continue
		}
		if len(link.Servers) > 64 {
			return nil, ErrCapacity
		}
		for _, server := range link.Servers {
			if server.Index != 0 && server.Index != binding.Index {
				continue
			}
			address, ok := netip.AddrFromSlice(server.Address)
			if !ok && server.Text != "" {
				address, _ = netip.ParseAddr(server.Text)
			}
			if !usableDNSUpstream(address, binding.Source) {
				continue
			}
			port := server.Port
			if port == 0 {
				port = 53
			}
			endpoint := netip.AddrPortFrom(address, port)
			if link.Index == 0 {
				global = append(global, endpoint)
			} else {
				specific = append(specific, endpoint)
			}
		}
	}
	if len(specific) == 0 {
		specific = global
	}
	return uniqueDNSUpstreams(specific, binding.Source)
}
