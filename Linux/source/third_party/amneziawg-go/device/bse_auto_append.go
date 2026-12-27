// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func (s *bseAutoScheduler) consumeQueued(controller *bse.ModeController, bytes int) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	s.queuedBytes -= bytes
	_ = controller.SetQueueNow(uint64(s.queuedBytes))
}

func (s *bseAutoScheduler) clearQueued(controller *bse.ModeController) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	s.queuedBytes = 0
	_ = controller.SetQueueNow(0)
}

// appendBSEPackets preserves the episode's existing raw-IP or preplanned-frame representation.
func (peer *Peer) appendBSEPackets(key *Keypair, packets [][]byte, bytes int) bool {
	original := packets
	s := &peer.bseScheduler
	controller := peer.bseMode.Load()
	if controller == nil || s.held == nil || s.key != key {
		return false
	}
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	peer.endpoint.Lock()
	defer peer.endpoint.Unlock()
	if peer.keypairs.current != key || key.sendNonce.Load() >= RejectAfterMessages || time.Since(key.created) >= peer.device.keychainExpireTime() || !peer.isRunning.Load() || peer.device.isClosed() || !peer.autonomousBSEAllowedLocked(key) || peer.endpoint.val == nil || peer.endpoint.val.DstToString() != s.path {
		return false
	}
	window, ok := s.held.ProgressiveAppendWindow()
	if !ok {
		return peer.appendBSEForExitLocked(key, original, bytes, controller)
	}
	c := key.bseReceive
	var counts []int
	var exitCost uint64
	var err error
	var frames []bse.Datagram
	var useful []int
	if s.wholePackets {
		counts, exitCost, err = key.bsePacketizer.FitWholePackets(c.peerID, c.generation, packets, window.Slots)
	} else {
		frames, counts, exitCost, err = key.bsePacketizer.PlanSlotFrames(c.peerID, c.generation, packets, window.Slots)
		defer func() {
			for _, frame := range frames {
				clear(frame.Plaintext)
			}
		}()
		if err == nil {
			packets, useful, err = framePayloads(frames)
		}
	}
	if err != nil {
		return peer.appendBSEForExitLocked(key, original, bytes, controller)
	}
	plan := make([]int, window.TotalSlots)
	copy(plan[window.FirstSlot:], counts)
	if err := s.held.AppendProgressive(packets, plan, max(1, exitCost)); err != nil {
		return peer.appendBSEForExitLocked(key, original, bytes, controller)
	}
	for _, frame := range frames {
		frame.Plaintext = nil
		s.frames = append(s.frames, frame)
	}
	s.frameBytes = append(s.frameBytes, useful...)
	s.queuedBytes += bytes
	_ = controller.SetQueueNow(uint64(s.queuedBytes))
	return true
}

// The caller retains scheduler, queue, key and endpoint fences across metadata publication.
func (peer *Peer) appendBSEForExitLocked(key *Keypair, packets [][]byte, bytes int, controller *bse.ModeController) bool {
	s, c := &peer.bseScheduler, key.bseReceive
	var frames []bse.Datagram
	defer func() {
		for _, frame := range frames {
			clear(frame.Plaintext)
		}
	}()
	var cost uint64
	for _, packet := range packets {
		part, err := key.bsePacketizer.Plan(c.peerID, c.generation, [][]byte{packet})
		if err != nil {
			return false
		}
		frames = append(frames, part...)
		for _, frame := range part {
			cost += bse.DefenseCost(frame.OuterBytes, frame.CoreCredit)
		}
	}
	var useful []int
	if !s.wholePackets {
		var err error
		packets, useful, err = framePayloads(frames)
		if err != nil {
			return false
		}
	}
	if err := s.held.AppendForExit(packets, max(1, cost)); err != nil {
		return false
	}
	if !s.wholePackets {
		for _, frame := range frames {
			frame.Plaintext = nil
			s.frames = append(s.frames, frame)
		}
		s.frameBytes = append(s.frameBytes, useful...)
	}
	s.queuedBytes += bytes
	_ = controller.SetQueueNow(uint64(s.queuedBytes))
	return true
}
