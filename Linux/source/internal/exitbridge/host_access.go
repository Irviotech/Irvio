// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitbridge

import "net/netip"

func (b *Bridge) hostAllowed(source netip.Addr) bool {
	return b.c.HostAccess != nil && b.c.HostAccess(source)
}

// HostAccessBarrier waits for previously admitted host deliveries after a permission change.
func (b *Bridge) HostAccessBarrier() {
	b.hostMu.Lock()
	b.hostMu.Unlock()
}
