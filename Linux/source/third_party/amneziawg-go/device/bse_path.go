// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// bseNoisePath is immutable evidence of a Noise exchange, not transport confirmation.
type bseNoisePath struct {
	address string
	epoch   uint64
}

func noisePathTag(message any) [32]byte {
	var wire bytes.Buffer
	if err := binary.Write(&wire, binary.LittleEndian, message); err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(wire.Bytes())
}

// advanceBSEPathLocked precedes endpoint assignment and never treats object identity as roaming.
func (peer *Peer) advanceBSEPathLocked(endpoint conn.Endpoint) bool {
	old, current := "", ""
	if peer.endpoint.val != nil {
		old = peer.endpoint.val.DstToString()
	}
	if endpoint != nil {
		current = endpoint.DstToString()
	}
	if old == current {
		return false
	}
	if peer.endpoint.bseEpoch == ^uint64(0) {
		peer.endpoint.bseEpochExhausted = true
	} else {
		peer.endpoint.bseEpoch++
	}
	return true
}

// bindBSENoisePath rejects delayed processing of an overwritten Noise transaction.
func (peer *Peer) bindBSENoisePath(tag [32]byte, endpoint conn.Endpoint, epoch uint64) {
	if endpoint == nil || tag == ([32]byte{}) {
		return
	}
	h := &peer.handshake
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if h.bseNoiseTag != tag || h.state != handshakeInitiationConsumed && h.state != handshakeResponseConsumed {
		return
	}
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	if peer.endpoint.val == nil || epoch == 0 || peer.endpoint.bseEpoch != epoch || peer.endpoint.bseEpochExhausted || peer.endpoint.val.DstToString() != endpoint.DstToString() {
		return
	}
	h.bseNoisePath = bseNoisePath{endpoint.DstToString(), peer.endpoint.bseEpoch}
}

func (peer *Peer) noisePathMatchesLocked(key *Keypair) bool {
	return key != nil && key.bseNoisePath.epoch != 0 && !peer.endpoint.bseEpochExhausted && peer.endpoint.val != nil && key.bseNoisePath.epoch == peer.endpoint.bseEpoch && key.bseNoisePath.address == peer.endpoint.val.DstToString()
}

// confirmBSEReceived follows AEAD/replay and current-key promotion, never plaintext parsing.
func (peer *Peer) confirmBSEReceived(key *Keypair, source conn.Endpoint) {
	if key == nil || key.bseCaps == nil || source == nil {
		return
	}
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	if peer.keypairs.current != key {
		return
	}
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	if !peer.noisePathMatchesLocked(key) || source.DstToString() != key.bseNoisePath.address || time.Since(key.created) >= peer.device.keychainExpireTime() {
		return
	}
	if _, valid := key.bseCaps.Local(); valid {
		key.bsePathConfirmed.Store(true)
	}
}

func (peer *Peer) autonomousBSEAllowedLocked(key *Keypair) bool {
	return peer.keypairs.current == key && peer.noisePathMatchesLocked(key) && key.bsePathConfirmed.Load()
}

// Initial initiator RX_CAPS may itself serve as the required transport confirmation.
func (peer *Peer) capsBSEAllowedLocked(key *Keypair) bool {
	return peer.keypairs.current == key && peer.noisePathMatchesLocked(key) && (key.bsePathConfirmed.Load() || key.isInitiator)
}

func (peer *Peer) capsBSEPathReady(key *Keypair) bool {
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	return peer.capsBSEAllowedLocked(key)
}

// sendBSEBuffers retains endpoint fencing through Bind; callers retain keypairs and key fences.
func (peer *Peer) sendBSEBuffers(key *Keypair, buffers [][]byte, credits []uint64, caps bool, admit func() error, optional ...bool) (result error) {
	bindCalled := false
	defer func() {
		if caps {
			peer.device.bseStats.localCapsTX.record(result, bindCalled)
		}
	}()
	var failedController *bse.ModeController
	defer func() {
		if failedController != nil {
			_ = failedController.ObserveNow(bse.CongestionOn)
		}
	}()
	d := peer.device
	d.net.RLock()
	defer d.net.RUnlock()
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	endpoint := peer.endpoint.val
	if key == nil || endpoint == nil || d.isClosed() {
		return bse.ErrSchedule
	}
	if err := peer.device.checkBSESendCeiling(peer.bseSendCeiling.Load(), buffers, endpoint); err != nil {
		return err
	}
	err := d.sendBudgetedAdmittedWithSend(buffers, endpoint, credits, func() error {
		if !peer.isRunning.Load() || time.Since(key.created) >= d.keychainExpireTime() || caps && !peer.capsBSEAllowedLocked(key) {
			return bse.ErrSchedule
		}
		if admit != nil {
			if err := admit(); err != nil {
				return err
			}
		}
		if peer.endpoint.clearSrcOnTx {
			endpoint.ClearSrc()
			peer.endpoint.clearSrcOnTx = false
		}
		return nil
	}, func() error {
		return peer.withHPSubmit(func() error {
			bindCalled = true
			err := d.sendObservedBSE(buffers, endpoint, credits)
			if err != nil {
				failedController = peer.bseMode.Load()
			}
			return err
		})
	}, true, len(optional) > 0 && optional[0])
	if err == nil {
		for _, buffer := range buffers {
			peer.txBytes.Add(uint64(len(buffer)))
		}
		if key.isInitiator && peer.keypairs.current == key && peer.noisePathMatchesLocked(key) {
			key.bsePathConfirmed.Store(true)
		}
	}
	return err
}
