// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "github.com/amnezia-vpn/amneziawg-go/v3/bse"

// BSEAcceptedCaps is the last accepted catalog observation, not current peer readiness.
type BSEAcceptedCaps struct {
	Accepted                      bool
	PeerGeneration, KeyGeneration uint64
	CatalogPresent                bool
	Catalog                       bse.Catalog
}

func (c *bseSendCounters) recordAcceptedCaps(context bseReceiveContext, caps *bse.KeyCapabilities) {
	remote, accepted := caps.Remote()
	if !accepted {
		return
	}
	catalog, present := remote.Catalog()
	c.lastAcceptedCaps.Store(&BSEAcceptedCaps{Accepted: true, PeerGeneration: context.peerID,
		KeyGeneration: context.generation, CatalogPresent: present, Catalog: catalog})
}

func (c *bseSendCounters) acceptedCapsSnapshot() BSEAcceptedCaps {
	if s := c.lastAcceptedCaps.Load(); s != nil {
		return *s
	}
	return BSEAcceptedCaps{}
}
