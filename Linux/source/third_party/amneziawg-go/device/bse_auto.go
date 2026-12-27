// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

type bseAutoScheduler struct {
	sync.Mutex
	ingressMu        sync.Mutex
	profile          bse.ScheduleProfile
	stopping, active bool
	cancel           context.CancelFunc
	idleCancel       context.CancelFunc
	workers          sync.WaitGroup
	queueMu          sync.Mutex
	queuedBytes      int
	held             *bse.PacketHold
	key              *Keypair
	path             string
	wholePackets     bool
	frames           []bse.Datagram
	frameBytes       []int
	ordinaryPending  atomic.Int64
}

// tryBSESchedule transfers only after funded holding succeeds; rejection leaves the caller's data intact.
func (peer *Peer) tryBSESchedule(key *Keypair, packets [][]byte) (accepted bool) {
	return peer.tryBSEScheduleObserved(key, packets, nil)
}

func (peer *Peer) tryBSEScheduleObserved(key *Keypair, packets [][]byte, rejected func(string)) (accepted bool) {
	stage := "scheduler-lock-or-input"
	defer func() {
		if !accepted && rejected != nil {
			rejected(stage)
		}
	}()
	s := &peer.bseScheduler
	if s.profile == (bse.ScheduleProfile{}) || len(packets) == 0 || len(packets) > bse.MaxRecords || !s.TryLock() {
		return false
	}
	defer s.Unlock()
	stage = "ordinary-send-pending"
	if s.ordinaryPending.Load() != 0 {
		return false
	}
	stage = "scheduler-or-key-state"
	if s.stopping || !peer.isRunning.Load() || key == nil || key.bsePacketizer == nil || key.bseReceive == nil {
		return false
	}
	stage = "packet-bounds"
	total := 0
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > 65535 || len(packet) > 256*1024-total {
			return false
		}
		total += len(packet)
	}
	controller := peer.bseMode.Load()
	stage = "capabilities"
	if key.bseCaps.CanSendUseful() != nil {
		return false
	}
	if s.active {
		stage = "append-active-episode"
		return peer.appendBSEPackets(key, packets, total)
	}
	stage = "queue-observation"
	if controller == nil || controller.SetQueueNow(uint64(total)) != nil {
		return false
	}
	defer func() {
		if !accepted {
			_ = controller.SetQueueNow(0)
		}
	}()
	stage = "controller-mode"
	state, err := controller.StateNow()
	if err != nil || state.Mode != bse.Active && state.Mode != bse.Bulk {
		return false
	}
	stage = "dummy"
	dummy, err := key.bsePacketizer.Dummy()
	if err != nil {
		return false
	}
	stage = "sample-episode"
	proposal, err := key.bseCaps.SampleCoverEpisodeNow(s.profile, state.Mode, uint32(dummy.OuterBytes), uint32(peer.keypairs.bseOuterLimit))
	if err != nil {
		return false
	}
	stage = "holding-duration"
	slots := proposal.Slots()
	holding := min(proposal.MaxHold(), slots[len(slots)-1].After)
	if holding <= 0 {
		return false
	}
	stage = "packet-plan"
	c := key.bseReceive
	counts, exitCost, err := key.bsePacketizer.FitWholePackets(c.peerID, c.generation, packets, slots)
	var frames []bse.Datagram
	var usefulBytes []int
	if err != nil {
		frames, counts, exitCost, err = key.bsePacketizer.PlanSlotFrames(c.peerID, c.generation, packets, slots)
		if err != nil {
			return false
		}
		defer func() {
			for _, frame := range frames {
				clear(frame.Plaintext)
			}
		}()
		packets, usefulBytes, err = framePayloads(frames)
		if err != nil {
			return false
		}
	}
	stage = "admit-episode"
	grant, path, err := peer.admitBSEEpisode(key, proposal, holding, max(1, exitCost))
	if err != nil {
		stage += ": " + err.Error()
		return false
	}
	stage = "hold-packets"
	held, err := grant.HoldPacketsWithExit(packets, holding)
	if err != nil {
		stage += ": " + err.Error()
		_ = grant.Cancel()
		peer.device.bseStats.recordPolicyCancellation(grant.PolicyCancellation())
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.active, s.cancel = true, cancel
	s.held, s.key, s.path, s.wholePackets = held, key, path, frames == nil
	s.queueMu.Lock()
	s.queuedBytes = total
	s.frames = append([]bse.Datagram(nil), frames...)
	for i := range s.frames {
		s.frames[i].Plaintext = nil
	}
	s.frameBytes = usefulBytes
	s.queueMu.Unlock()
	s.workers.Add(1)
	frameIndex := 0
	stage = "claim-worker"
	err = grant.EnqueueProgressiveHeldWithExit(ctx, held, counts, func(ctx context.Context, slot bse.Slot, packets [][]byte) (bse.PreparedSlot, error) {
		if frames != nil && len(packets) > 0 {
			frame, err := s.takeFrameMetadata(controller, frameIndex, packets)
			if err != nil {
				return bse.PreparedSlot{}, err
			}
			frameIndex++
			return peer.prepareBSEFrameSlot(ctx, key, path, slot, nil, &frame)
		}
		bytes := 0
		for _, packet := range packets {
			bytes += len(packet)
		}
		s.consumeQueued(controller, bytes)
		return peer.prepareBSESlot(ctx, key, path, slot, packets)
	}, func(ctx context.Context, packets [][]byte) error {
		s.clearQueued(controller)
		if frames != nil {
			rest, err := s.exitFrameMetadata(packets)
			if err != nil {
				return err
			}
			return peer.sendBSEExitFrames(ctx, key, path, grant, nil, rest)
		}
		return peer.sendBSEExit(ctx, key, path, grant, packets)
	}, func(err error) {
		defer s.workers.Done()
		defer cancel()
		defer func() {
			s.Lock()
			s.clearQueued(controller)
			s.active = false
			s.cancel = nil
			s.held, s.key, s.path, s.wholePackets = nil, nil, "", false
			s.resetFrameMetadata()
			s.Unlock()
		}()
		_ = grant.Cancel()
		if err == nil {
			peer.device.bseStats.completed.Add(1)
		} else if ctx.Err() == nil && peer.isRunning.Load() {
			peer.device.bseStats.recordScheduleOutcome(err, grant.ReadinessCancelled(), grant.ReadinessLoss())
		}
	}, func(run func()) bool {
		out := peer.device.GetOutboundElementsContainer()
		out.bseRun = run
		select {
		case peer.queue.outbound.c <- out:
			return true
		default:
			peer.device.PutOutboundElementsContainer(out)
			return false
		}
	})
	if err != nil {
		cancel()
		stage += ": " + err.Error()
		_ = grant.Cancel()
		s.active, s.cancel = false, nil
		s.held, s.key, s.path, s.wholePackets = nil, nil, "", false
		s.resetFrameMetadata()
		s.clearQueued(controller)
		s.workers.Done()
		return false
	}
	peer.device.bseStats.scheduled.Add(1)
	return true
}

func (peer *Peer) stopBSEScheduler() {
	s := &peer.bseScheduler
	s.Lock()
	s.stopping = true
	if s.idleCancel != nil {
		s.idleCancel()
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.Unlock()
	s.workers.Wait()
}
