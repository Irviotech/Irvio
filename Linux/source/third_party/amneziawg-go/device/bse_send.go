// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"crypto/rand"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func (peer *Peer) releaseBSEStaged(c *QueueOutboundElementsContainer) {
	for _, elem := range c.elems {
		peer.device.PutMessageBuffer(elem.buffer)
		peer.device.PutOutboundElement(elem)
	}
	peer.device.PutOutboundElementsContainer(c)
}

// sendBSEStaged never restages a prepared container under another key.
func (peer *Peer) sendBSEStaged(key *Keypair, input *QueueOutboundElementsContainer) {
	defer peer.releaseBSEStaged(input)
	if key.bsePacketizer == nil || key.bseReceive == nil {
		return
	}
	var packets [][]byte
	for _, elem := range input.elems {
		if !elem.isKeepalive {
			packets = append(packets, elem.packet)
		}
	}
	var plan []bse.Datagram
	peer.device.bseStats.stagedOriginalIPs.Add(uint64(len(packets)))
	if len(packets) > 0 {
		if reason, err := key.bseCaps.UsefulSendStatus(); err != nil {
			if err == bse.ErrFeatureUnconfirmed {
				peer.device.bseStats.recordFeatureFailure(key.bseReceive, reason)
				peer.device.bseStats.featureUnconfirmed.Add(uint64(len(packets)))
				switch reason {
				case "PEER_CAPS_NOT_RECEIVED":
					peer.device.bseStats.peerCapsNotReceived.Add(uint64(len(packets)))
				case "FEATURE_NOT_ADVERTISED":
					peer.device.bseStats.featureNotAdvertised.Add(uint64(len(packets)))
				case "FEATURE_PARAMS_UNUSABLE":
					peer.device.bseStats.featureParamsUnusable.Add(uint64(len(packets)))
				}
			}
			return
		}
	}
	if len(packets) > 0 && peer.tryBSESchedule(key, packets) {
		return
	}
	if len(packets) > 0 {
		s := &peer.bseScheduler
		s.Lock()
		if s.held != nil {
			_ = s.held.RequestProgressiveExit()
		}
		s.Unlock()
	}
	c := key.bseReceive
	for start := 0; start < len(packets); start += bse.MaxRecords {
		end := min(start+bse.MaxRecords, len(packets))
		part, err := key.bsePacketizer.Plan(c.peerID, c.generation, packets[start:end])
		if err != nil {
			return
		}
		plan = append(plan, part...)
	}
	if len(packets) == 0 {
		dummy, err := key.bsePacketizer.Dummy()
		if err != nil {
			return
		}
		plan = []bse.Datagram{dummy}
	}
	peer.sendBSEPlan(key, plan, len(packets) > 0, false)
	if len(packets) > 0 && peer.device.bseSendDomain.Load().TrafficFunded() {
		policy := peer.device.bseSendDomain.Load().AdaptiveCoverPolicy()
		var draw [3]byte
		if _, err := rand.Read(draw[:]); err != nil || policy.OneIn == 0 || draw[0]%policy.OneIn != 0 {
			return
		}
		frame, err := key.bsePacketizer.Dummy()
		if err != nil {
			return
		}
		padding := (uint16(draw[1])<<8 | uint16(draw[2])) % (policy.MaxPadding + 1)
		target := frame.OuterBytes + uint64(padding)
		if padded, err := key.bsePacketizer.PadTo(frame, target); err == nil {
			frame = padded
		}
		peer.sendBSEPlanOptional(key, []bse.Datagram{frame}, false, false, true)
	}
}

func (peer *Peer) sendBSEPlan(key *Keypair, plan []bse.Datagram, useful, caps bool) {
	peer.sendBSEPlanOptional(key, plan, useful, caps, false)
}

func (peer *Peer) sendBSEPlanOptional(key *Keypair, plan []bse.Datagram, useful, caps, optional bool) {
	for start := 0; start < len(plan); start += peer.device.BatchSize() {
		out := peer.device.GetOutboundElementsContainer()
		end := min(start+peer.device.BatchSize(), len(plan))
		key.bseReceiveMu.RLock()
		_, valid := key.bseCaps.Local()
		if useful && key.bseCaps.CanSendUseful() != nil {
			key.bseReceiveMu.RUnlock()
			peer.device.PutOutboundElementsContainer(out)
			return
		}
		if !valid || time.Since(key.created) >= peer.device.keychainExpireTime() || key.sendNonce.Load() >= RejectAfterMessages {
			key.bseReceiveMu.RUnlock()
			peer.device.PutOutboundElementsContainer(out)
			return
		}
		for _, datagram := range plan[start:end] {
			elem := peer.device.NewOutboundElement()
			offset := int(elem.padding) + MessageTransportHeaderSize
			if offset+len(datagram.Plaintext)+16 > len(elem.buffer) {
				peer.device.PutMessageBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
				continue
			}
			elem.nonce = key.sendNonce.Add(1) - 1
			if elem.nonce >= RejectAfterMessages {
				peer.device.PutMessageBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
				break
			}
			elem.peer, elem.keypair = peer, key
			elem.packet = elem.buffer[offset : offset+len(datagram.Plaintext)]
			copy(elem.packet, datagram.Plaintext)
			elem.isKeepalive = !useful
			elem.bseOptional = optional
			elem.bseCapsPacket = caps
			elem.bseCoreCredit, elem.bseOuterBytes = datagram.CoreCredit, datagram.OuterBytes
			out.elems = append(out.elems, elem)
		}
		key.bseReceiveMu.RUnlock()
		if len(out.elems) == 0 || !peer.isRunning.Load() {
			peer.releaseBSEStaged(out)
			return
		}
		out.Lock()
		if useful {
			out.trackBSEOrdinary(&peer.bseScheduler)
		}
		peer.queue.outbound.c <- out
		peer.device.queue.encryption.c <- out
	}
}
