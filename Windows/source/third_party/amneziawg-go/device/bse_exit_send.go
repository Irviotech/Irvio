// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"golang.org/x/crypto/chacha20poly1305"
)

// sendBSEExit consumes one funded exception synchronously; callers must never replay partial sends.
func (peer *Peer) sendBSEExit(ctx context.Context, key *Keypair, path string, grant *bse.ReservedEpisode, packets [][]byte) error {
	return peer.sendBSEExitFrames(ctx, key, path, grant, packets, nil)
}

// sendBSEExitFrames preserves previously assigned fragment IDs and credit for a remaining suffix.
func (peer *Peer) sendBSEExitFrames(ctx context.Context, key *Keypair, path string, grant *bse.ReservedEpisode, packets [][]byte, planned []bse.Datagram) error {
	if ctx == nil || len(packets)+len(planned) == 0 || len(packets)+len(planned) > bse.MaxRecords || len(packets) > 0 && len(planned) > 0 {
		return bse.ErrSchedule
	}
	total := 0
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > 65535 || len(packet) > 256*1024-total {
			return bse.ErrSchedule
		}
		total += len(packet)
	}
	for _, frame := range planned {
		if len(frame.Plaintext) == 0 || len(frame.Plaintext) > 65535 || len(frame.Plaintext) > 256*1024-total {
			return bse.ErrSchedule
		}
		total += len(frame.Plaintext)
	}
	d := peer.device
	domain := d.bseSendDomain.Load()
	if domain == nil {
		return bse.ErrBudget
	}
	peer.keypairs.RLock()
	if key == nil || peer.keypairs.current != key || key.bseCaps == nil || key.bsePacketizer == nil || key.bseReceive == nil {
		peer.keypairs.RUnlock()
		return bse.ErrSchedule
	}
	key.bseReceiveMu.RLock()
	d.net.RLock()
	peer.endpoint.Lock()
	var elements []*QueueOutboundElement
	sent := false
	var failedController *bse.ModeController
	defer func() {
		peer.endpoint.Unlock()
		d.net.RUnlock()
		key.bseReceiveMu.RUnlock()
		peer.keypairs.RUnlock()
		if failedController != nil {
			_ = failedController.ObserveNow(bse.CongestionOn)
		}
		for _, elem := range elements {
			d.PutMessageBuffer(elem.buffer)
			d.PutOutboundElement(elem)
		}
		if sent {
			peer.observeBSEMode(bse.UsefulTx)
			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketSent()
			peer.timersDataSent()
			peer.keepKeyFreshSending()
		}
	}()
	endpoint := peer.endpoint.val
	_, valid := key.bseCaps.Local()
	if !valid || ctx.Err() != nil || !peer.isRunning.Load() || d.isClosed() || time.Since(key.created) >= d.keychainExpireTime() || endpoint == nil || endpoint.DstToString() != path || endpoint.DstIP().Is6() != peer.keypairs.bseIPv6 {
		return bse.ErrSchedule
	}
	c := key.bseReceive
	if err := key.bseCaps.CanSendUseful(); err != nil {
		return err
	}
	plan := planned
	if plan == nil {
		var err error
		plan, err = key.bsePacketizer.Plan(c.peerID, c.generation, packets)
		if err != nil {
			return err
		}
	}
	header := 28
	if endpoint.DstIP().Is6() {
		header = 48
	}
	var buffers [][]byte
	var credits []uint64
	var cost uint64
	for _, frame := range plan {
		if planned != nil {
			checked, err := key.bsePacketizer.PadTo(frame, frame.OuterBytes)
			if err != nil {
				return err
			}
			clear(checked.Plaintext)
		}
		elem := d.NewOutboundElement()
		elements = append(elements, elem)
		offset := int(elem.padding) + MessageTransportHeaderSize
		if offset+len(frame.Plaintext)+16 > len(elem.buffer) || key.sendNonce.Load() >= RejectAfterMessages {
			return bse.ErrSchedule
		}
		elem.nonce = key.sendNonce.Add(1) - 1
		if elem.nonce >= RejectAfterMessages {
			return bse.ErrSchedule
		}
		elem.peer, elem.keypair = peer, key
		elem.packet = elem.buffer[offset : offset+len(frame.Plaintext)]
		copy(elem.packet, frame.Plaintext)
		var nonce [chacha20poly1305.NonceSize]byte
		d.encryptOutboundElement(elem, &nonce)
		if len(elem.packet) == 0 || uint64(len(elem.packet)+header) != frame.OuterBytes {
			return bse.ErrSchedule
		}
		cost += bse.DefenseCost(frame.OuterBytes, frame.CoreCredit)
		buffers = append(buffers, elem.packet)
		credits = append(credits, frame.CoreCredit)
	}
	if err := peer.device.checkBSESendCeiling(peer.bseSendCeiling.Load(), buffers, endpoint); err != nil {
		return err
	}
	return domain.SubmitExit(grant, cost, func() error {
		if ctx.Err() != nil || !peer.isRunning.Load() || d.isClosed() || time.Since(key.created) >= d.keychainExpireTime() {
			return bse.ErrSchedule
		}
		return nil
	}, func() error {
		return peer.withHPSubmit(func() error {
			if peer.endpoint.clearSrcOnTx {
				endpoint.ClearSrc()
				peer.endpoint.clearSrcOnTx = false
			}
			batch := max(1, d.BatchSize())
			for start := 0; start < len(buffers); start += batch {
				end := min(start+batch, len(buffers))
				if err := d.sendObservedBSE(buffers[start:end], endpoint, credits[start:end]); err != nil {
					failedController = peer.bseMode.Load()
					return err
				}
				sent = true
				for _, buffer := range buffers[start:end] {
					peer.txBytes.Add(uint64(len(buffer)))
				}
			}
			if key.isInitiator && peer.noisePathMatchesLocked(key) {
				key.bsePathConfirmed.Store(true)
			}
			return nil
		})
	})
}
