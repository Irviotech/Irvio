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

// runBSESlots is an experimental synchronous path; pick must not hold packets before a slot.
func (peer *Peer) runBSESlots(ctx context.Context, key *Keypair, proposal bse.Episode, pick func(bse.Slot) ([][]byte, error)) error {
	grant, path, err := peer.admitBSEEpisode(key, proposal, 0, 0)
	if err != nil {
		return err
	}
	return grant.Run(ctx, func(ctx context.Context, slot bse.Slot) (bse.PreparedSlot, error) {
		var packets [][]byte
		if pick != nil {
			var err error
			packets, err = pick(slot)
			if err != nil {
				return bse.PreparedSlot{}, err
			}
		}
		return peer.prepareBSESlot(ctx, key, path, slot, packets)
	})
}

// runBSEHeldSlots owns pre-paid useful waiting, not a general staged-queue controller.
func (peer *Peer) runBSEHeldSlots(ctx context.Context, key *Keypair, proposal bse.Episode, packets [][]byte) error {
	domain := peer.device.bseSendDomain.Load()
	slots := proposal.Slots()
	if domain == nil || len(slots) == 0 || key == nil || key.bsePacketizer == nil || key.bseReceive == nil {
		return bse.ErrSchedule
	}
	if len(packets) > 0 {
		if err := key.bseCaps.CanSendUseful(); err != nil {
			return err
		}
	}
	holding := min(proposal.MaxHold(), slots[len(slots)-1].After)
	if holding <= 0 {
		return bse.ErrSchedule
	}
	c := key.bseReceive
	plan, err := key.bsePacketizer.Plan(c.peerID, c.generation, packets)
	if err != nil {
		return err
	}
	var exitCost uint64
	for _, frame := range plan {
		exitCost += bse.DefenseCost(frame.OuterBytes, frame.CoreCredit)
	}
	grant, path, err := peer.admitBSEEpisode(key, proposal, holding, max(1, exitCost))
	if err != nil {
		return err
	}
	defer grant.Cancel()
	held, err := grant.HoldPacketsWithExit(packets, holding)
	if err != nil {
		return err
	}
	return grant.RunHeldWithExit(ctx, held, func(ctx context.Context, slot bse.Slot, packets [][]byte) (bse.PreparedSlot, error) {
		return peer.prepareBSESlot(ctx, key, path, slot, packets)
	}, func(ctx context.Context, packets [][]byte) error {
		return peer.sendBSEExit(ctx, key, path, grant, packets)
	})
}

// admitBSEEpisode reconciles readiness while key and endpoint remain fenced through attachment.
func (peer *Peer) admitBSEEpisode(key *Keypair, proposal bse.Episode, holding time.Duration, exitBytes uint64) (*bse.ReservedEpisode, string, error) {
	d := peer.device
	domain := d.bseSendDomain.Load()
	if domain == nil {
		return nil, "", bse.ErrBudget
	}
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	keyReady := key != nil && peer.keypairs.current == key && key.bseCaps != nil && peer.isRunning.Load() && !d.isClosed() && key.sendNonce.Load() < RejectAfterMessages && time.Since(key.created) < d.keychainExpireTime()
	if keyReady {
		_, keyReady = key.bseCaps.Local()
	}
	pathReady := keyReady && peer.autonomousBSEAllowedLocked(key)
	controller := peer.bseMode.Load()
	var state bse.ModeState
	if controller != nil {
		if err := controller.ReconcileReadiness(keyReady, pathReady); err != nil {
			return nil, "", err
		}
		var err error
		state, err = controller.StateNow()
		if err != nil {
			return nil, "", err
		}
		if !state.CanStart || state.Mode != proposal.Mode() {
			return nil, "", bse.ErrSchedule
		}
	}
	if !pathReady {
		return nil, "", bse.ErrSchedule
	}
	path := peer.endpoint.val.DstToString()
	hint, hinted := key.bseCaps.PeekHint(time.Now())
	if selected, ok := proposal.SelectedHint(); ok {
		if !hinted || selected != hint {
			return nil, "", bse.ErrSchedule
		}
	} else {
		hinted = hinted && hint.ProfileID == 0
	}
	if hinted {
		var err error
		proposal, err = proposal.WithDeadline(hint.ExpiresAt)
		if err != nil {
			return nil, "", err
		}
	}
	grant, err := domain.AdmitEpisode(proposal, holding, exitBytes)
	if err != nil {
		return nil, "", err
	}
	if controller != nil {
		if err := controller.AttachNow(grant, state.Revision); err != nil {
			return nil, "", err
		}
	}
	if hinted {
		if !key.bseCaps.ConsumeHint(hint) {
			_ = grant.Cancel()
			return nil, "", bse.ErrSchedule
		}
	}
	observation := BSEEpisodeAdmission{EndpointEpoch: peer.endpoint.bseEpoch, BudgetEpoch: grant.BudgetEpoch(), BudgetDomainID: domain.DiagnosticID()}
	if key.bseReceive != nil {
		observation.PeerGeneration, observation.KeyGeneration = key.bseReceive.peerID, key.bseReceive.generation
	}
	d.bseStats.recordEpisodeAdmission(observation)
	return grant, path, nil
}

// prepareBSESlot retains key/net/path fences until Release, in normal sender lock order.
func (peer *Peer) prepareBSESlot(ctx context.Context, key *Keypair, path string, slot bse.Slot, packets [][]byte) (bse.PreparedSlot, error) {
	return peer.prepareBSEFrameSlot(ctx, key, path, slot, packets, nil)
}

// prepareBSEFrameSlot accepts only frames already planned for this retained key/path.
func (peer *Peer) prepareBSEFrameSlot(ctx context.Context, key *Keypair, path string, slot bse.Slot, packets [][]byte, planned *bse.Datagram) (bse.PreparedSlot, error) {
	useful := len(packets) > 0 || planned != nil
	d := peer.device
	peer.keypairs.RLock()
	if key == nil || peer.keypairs.current != key || key.bseCaps == nil || key.bsePacketizer == nil || key.bseReceive == nil {
		peer.keypairs.RUnlock()
		return bse.PreparedSlot{}, bse.ErrSchedule
	}
	key.bseReceiveMu.RLock()
	d.net.RLock()
	peer.endpoint.Lock()
	var elem *QueueOutboundElement
	sent := false
	var failedController *bse.ModeController
	release := func() {
		peer.endpoint.Unlock()
		d.net.RUnlock()
		key.bseReceiveMu.RUnlock()
		peer.keypairs.RUnlock()
		if failedController != nil {
			_ = failedController.ObserveNow(bse.CongestionOn)
		}
		if elem != nil {
			d.PutMessageBuffer(elem.buffer)
			d.PutOutboundElement(elem)
		}
		if sent && useful {
			peer.observeBSEMode(bse.UsefulTx)
			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketSent()
			peer.timersDataSent()
			peer.keepKeyFreshSending()
		}
	}
	p := bse.PreparedSlot{Release: release}
	endpoint := peer.endpoint.val
	if !useful && !peer.autonomousBSEAllowedLocked(key) {
		return p, bse.ErrSchedule
	}
	_, valid := key.bseCaps.Local()
	if ctx.Err() != nil || !valid || !peer.isRunning.Load() || d.isClosed() || time.Since(key.created) >= d.keychainExpireTime() || endpoint == nil || endpoint.DstToString() != path || endpoint.DstIP().Is6() != peer.keypairs.bseIPv6 {
		return p, bse.ErrSchedule
	}
	var frame bse.Datagram
	if useful {
		if err := key.bseCaps.CanSendUseful(); err != nil {
			return p, err
		}
	}
	var err error
	if planned != nil {
		frame = *planned
	} else if len(packets) == 0 {
		frame, err = key.bsePacketizer.Dummy()
	} else {
		var plan []bse.Datagram
		c := key.bseReceive
		plan, err = key.bsePacketizer.Plan(c.peerID, c.generation, packets)
		if err == nil && len(plan) != 1 {
			err = bse.ErrSchedule
		}
		if err == nil {
			frame = plan[0]
		}
	}
	if err != nil {
		return p, err
	}
	frame, err = key.bsePacketizer.PadTo(frame, uint64(slot.OuterBytes))
	if err != nil {
		return p, err
	}
	elem = d.NewOutboundElement()
	offset := int(elem.padding) + MessageTransportHeaderSize
	if offset+len(frame.Plaintext)+16 > len(elem.buffer) {
		return p, bse.ErrSchedule
	}
	if key.sendNonce.Load() >= RejectAfterMessages {
		return p, bse.ErrSchedule
	}
	elem.nonce = key.sendNonce.Add(1) - 1
	if elem.nonce >= RejectAfterMessages {
		return p, bse.ErrSchedule
	}
	elem.peer, elem.keypair = peer, key
	elem.packet = elem.buffer[offset : offset+len(frame.Plaintext)]
	copy(elem.packet, frame.Plaintext)
	var nonce [chacha20poly1305.NonceSize]byte
	d.encryptOutboundElement(elem, &nonce)
	header := 28
	if endpoint.DstIP().Is6() {
		header = 48
	}
	if len(elem.packet) == 0 || uint64(len(elem.packet)+header) != frame.OuterBytes {
		return p, bse.ErrSchedule
	}
	p.OuterBytes = uint32(frame.OuterBytes)
	if err := peer.device.checkBSESendCeiling(peer.bseSendCeiling.Load(), [][]byte{elem.packet}, endpoint); err != nil {
		return p, err
	}
	p.CoreCredit = frame.CoreCredit
	p.Admit = func() error {
		if !peer.isRunning.Load() || d.isClosed() || time.Since(key.created) >= d.keychainExpireTime() {
			return bse.ErrSchedule
		}
		return nil
	}
	p.Send = func() error {
		return peer.withHPSubmit(func() error {
			if peer.endpoint.clearSrcOnTx {
				endpoint.ClearSrc()
				peer.endpoint.clearSrcOnTx = false
			}
			err := d.sendObservedBSE([][]byte{elem.packet}, endpoint, []uint64{frame.CoreCredit})
			if err != nil {
				failedController = peer.bseMode.Load()
			}
			if err == nil {
				d.bseStats.scheduledOriginalIPs.Add(frame.ObserveScheduledSubmission())
				sent = true
				peer.txBytes.Add(uint64(len(elem.packet)))
				if useful && key.isInitiator && peer.noisePathMatchesLocked(key) {
					key.bsePathConfirmed.Store(true)
				}
			}
			return err
		})
	}
	return p, nil
}
