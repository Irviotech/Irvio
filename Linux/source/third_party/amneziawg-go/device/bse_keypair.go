// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "github.com/amnezia-vpn/amneziawg-go/v3/bse"

// These transitions run under Keypairs.Lock, before publishing the current key.
func supersedeBSECaps(key *Keypair) {
	if key != nil && key.bseCaps != nil {
		key.bseCaps.Supersede()
	}
}

func activateBSECaps(key *Keypair) {
	if key != nil && key.bseCaps != nil {
		key.bseCaps.Activate(true)
	}
}

// acceptBSECaps serializes admission with rekey, after complete authenticated parsing.
func (peer *Peer) acceptBSECaps(key *Keypair, body []byte) bse.CapsResult {
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	if key == nil || peer.keypairs.current != key || key.bseCaps == nil {
		return bse.CapsIgnored
	}
	return key.bseCaps.Accept(body)
}

// claimBSECaps retains the exact key reference for the eventual asynchronous send.
func (peer *Peer) claimBSECaps(key *Keypair) (bse.Capabilities, bool) {
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	if key == nil || peer.keypairs.current != key || key.bseCaps == nil {
		return bse.Capabilities{}, false
	}
	return key.bseCaps.ClaimFirst()
}
