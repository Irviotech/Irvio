/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"crypto/cipher"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/replay"
)

/* Due to limitations in Go and /x/crypto there is currently
 * no way to ensure that key material is securely ereased in memory.
 *
 * Since this may harm the forward secrecy property,
 * we plan to resolve this issue; whenever Go allows us to do so.
 */

type Keypair struct {
	bsePathConfirmed atomic.Bool
	bseNoisePath     bseNoisePath
	bsePacketizer    *bse.Packetizer
	bseCaps          *bse.KeyCapabilities
	bseReceiveMu     sync.RWMutex
	bseReceive       *bseReceiveContext
	sendNonce        atomic.Uint64
	send             cipher.AEAD
	receive          cipher.AEAD
	replayFilter     replay.Filter
	isInitiator      bool
	created          time.Time
	localIndex       uint32
	remoteIndex      uint32
}

type Keypairs struct {
	sync.RWMutex
	bseOuterLimit  int
	bseIPv6        bool
	bseLocal       bse.Capabilities
	bseRequired    bse.Capabilities
	bseCoverPolicy bse.CoverPolicy
	bsePeerID      uint64
	current        *Keypair
	previous       *Keypair
	next           atomic.Pointer[Keypair]
}

func (kp *Keypairs) Current() *Keypair {
	kp.RLock()
	defer kp.RUnlock()
	return kp.current
}

func (device *Device) DeleteKeypair(key *Keypair) {
	if key != nil {
		key.bseReceiveMu.Lock()
		defer key.bseReceiveMu.Unlock()
		if key.bseCaps != nil {
			key.bseCaps.Retire()
		}
		if c := key.bseReceive; c != nil {
			c.reassembly.DropGeneration(c.peerID, c.generation)
		}
		device.indexTable.Delete(key.localIndex)
	}
}
