// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

// startBSEIdle joins peer lifetime; quota provisioning belongs to the shared domain owner.
func (peer *Peer) startBSEIdle() {
	s := &peer.bseScheduler
	s.Lock()
	defer s.Unlock()
	if s.stopping || s.profile.IdleBytesPerSecond == 0 || s.idleCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.idleCancel = cancel
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		defer cancel()
		defer func() { s.Lock(); s.idleCancel = nil; s.Unlock() }()
		for {
			var random [8]byte
			if _, err := rand.Read(random[:]); err != nil {
				return
			}
			wait := 50*time.Millisecond + time.Duration(binary.LittleEndian.Uint64(random[:])%uint64(100*time.Millisecond))
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			peer.runBSEIdle(ctx)
		}
	}()
}

func (peer *Peer) runBSEIdle(ctx context.Context) {
	s := &peer.bseScheduler
	s.Lock()
	if s.stopping || s.active || ctx.Err() != nil || !peer.isRunning.Load() {
		s.Unlock()
		return
	}
	controller := peer.bseMode.Load()
	if controller == nil {
		s.Unlock()
		return
	}
	state, err := controller.StateNow()
	if err != nil || state.Mode != bse.Idle {
		s.Unlock()
		return
	}
	peer.keypairs.RLock()
	key := peer.keypairs.current
	if key == nil || key.bsePacketizer == nil {
		peer.keypairs.RUnlock()
		s.Unlock()
		return
	}
	dummy, err := key.bsePacketizer.Dummy()
	outer := peer.keypairs.bseOuterLimit
	peer.keypairs.RUnlock()
	if err != nil {
		s.Unlock()
		return
	}
	proposal, err := key.bseCaps.SampleCoverEpisodeNow(s.profile, bse.Idle, uint32(dummy.OuterBytes), uint32(outer))
	if err != nil {
		s.Unlock()
		return
	}
	grant, path, err := peer.admitBSEEpisode(key, proposal, 0, 0)
	if err != nil {
		s.Unlock()
		return
	}
	s.active = true
	s.Unlock()
	defer func() { s.Lock(); s.active = false; s.Unlock() }()
	peer.device.bseStats.scheduled.Add(1)
	err = grant.Run(ctx, func(ctx context.Context, slot bse.Slot) (bse.PreparedSlot, error) {
		return peer.prepareBSESlot(ctx, key, path, slot, nil)
	})
	if err == nil {
		peer.device.bseStats.completed.Add(1)
	}
}
