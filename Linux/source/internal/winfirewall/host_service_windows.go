// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package winfirewall

import (
	"golang.org/x/sys/windows"
	"net/netip"
)

// OpenOwnedHostService scopes a local service to exactly one authenticated tunnel client.
func OpenOwnedHostService(directory string, luid uint64, endpoint netip.AddrPort, client netip.Addr) (*OwnedControl, error) {
	return openOwnedRule(directory, func(id windows.GUID) (*Control, error) {
		return newControl(id, luid, endpoint, netip.PrefixFrom(client, 32), true)
	})
}
