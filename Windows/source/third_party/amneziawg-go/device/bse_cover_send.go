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

// sendBSECoverHint is a single best-effort attempt with no ACK, queue or automatic retry.
func (peer *Peer) sendBSECoverHint(ctx context.Context, key *Keypair, binding bse.CoverPolicy, id, duration uint16) error {
	if ctx == nil || ctx.Err() != nil {
		return bse.ErrSchedule
	}
	d := peer.device
	if d.bseSendDomain.Load() == nil {
		return bse.ErrBudget
	}
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	if key == nil || peer.keypairs.current != key || key.bseCaps == nil || key.bsePacketizer == nil {
		return bse.ErrSchedule
	}
	key.bseReceiveMu.RLock()
	defer key.bseReceiveMu.RUnlock()
	body, err := key.bseCaps.EncodeHint(binding, id, duration)
	if err != nil {
		return err
	}
	frame, err := key.bsePacketizer.CoverHintDatagram(body)
	if err != nil {
		return err
	}
	if !peer.isRunning.Load() || d.isClosed() || time.Since(key.created) >= d.keychainExpireTime() || key.sendNonce.Load() >= RejectAfterMessages {
		return bse.ErrSchedule
	}
	elem := d.NewOutboundElement()
	defer d.PutOutboundElement(elem)
	defer d.PutMessageBuffer(elem.buffer)
	offset := int(elem.padding) + MessageTransportHeaderSize
	if offset+len(frame.Plaintext)+16 > len(elem.buffer) {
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
	header := 28
	if peer.keypairs.bseIPv6 {
		header = 48
	}
	if len(elem.packet) == 0 || uint64(len(elem.packet)+header) != frame.OuterBytes {
		return bse.ErrSchedule
	}
	return peer.sendBSEBuffers(key, [][]byte{elem.packet}, nil, false, func() error {
		if ctx.Err() != nil || !peer.autonomousBSEAllowedLocked(key) || peer.endpoint.val.DstIP().Is6() != peer.keypairs.bseIPv6 {
			return bse.ErrSchedule
		}
		if !peer.bseHintWindow.allow(time.Now()) {
			return bse.ErrSchedule
		}
		return nil
	})
}
