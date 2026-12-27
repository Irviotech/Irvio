// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "github.com/amnezia-vpn/amneziawg-go/v3/bse"

func (peer *Peer) observeBSEMode(event bse.ActivityEvent) {
	if controller := peer.bseMode.Load(); controller != nil {
		_ = controller.ObserveNow(event)
	}
}
