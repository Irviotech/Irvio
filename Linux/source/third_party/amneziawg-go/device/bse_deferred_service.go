// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

type bsePendingService struct {
	sync.Mutex
	pending *bseServiceSubmit
}

type bseServiceSubmit struct {
	caps     bool
	key      *Keypair
	buffers  [][]byte
	admit    func() error
	deadline time.Time
	timer    *time.Timer
}

// Only ciphertext with no useful IP/credit may wait here; its nonce is never reassigned.
func (peer *Peer) deferBSEService(key *Keypair, buffers [][]byte, admit func() error, err error, caps ...bool) {
	var retry *bse.RetryError
	if !errors.As(err, &retry) {
		return
	}
	p := &peer.bseService
	p.Lock()
	defer p.Unlock()
	if !peer.timersActive() {
		return
	}
	if p.pending != nil {
		if p.pending.key == key {
			return
		}
		p.pending.timer.Stop()
		if p.pending.caps {
			peer.device.bseStats.localCapsTX.queueReplaced.Add(1)
		}
		p.pending = nil
	}
	total := 0
	for _, buf := range buffers {
		if len(buf) > 65536-total {
			return
		}
		total += len(buf)
	}
	if len(buffers) > 256 {
		return
	}
	s := &bseServiceSubmit{key: key, admit: admit, deadline: time.Now().Add(500 * time.Millisecond), buffers: make([][]byte, len(buffers))}
	s.caps = len(caps) > 0 && caps[0]
	for i, buf := range buffers {
		s.buffers[i] = append([]byte(nil), buf...)
	}
	p.pending = s
	peer.armBSEService(s, retry.Delay)
}

func (peer *Peer) armBSEService(s *bseServiceSubmit, delay time.Duration) {
	delay = max(delay, time.Millisecond)
	if time.Now().Add(delay).After(s.deadline) {
		if s.caps {
			peer.device.bseStats.localCapsTX.queueDeadline.Add(1)
		}
		peer.bseService.pending = nil
		return
	}
	s.timer = time.AfterFunc(delay, func() {
		p := &peer.bseService
		p.Lock()
		defer p.Unlock()
		if p.pending != s {
			return
		}
		if !time.Now().Before(s.deadline) {
			if s.caps {
				peer.device.bseStats.localCapsTX.queueDeadline.Add(1)
			}
			p.pending = nil
			return
		}
		if !peer.timersActive() {
			if s.caps {
				peer.device.bseStats.localCapsTX.queueStopped.Add(1)
			}
			p.pending = nil
			return
		}
		peer.keypairs.RLock()
		defer peer.keypairs.RUnlock()
		if peer.keypairs.current != s.key {
			if s.caps {
				peer.device.bseStats.localCapsTX.queueReplaced.Add(1)
			}
			p.pending = nil
			return
		}
		s.key.bseReceiveMu.RLock()
		defer s.key.bseReceiveMu.RUnlock()
		_, valid := s.key.bseCaps.Local()
		if !valid || time.Since(s.key.created) >= peer.device.keychainExpireTime() || s.key.sendNonce.Load() >= RejectAfterMessages {
			if s.caps {
				peer.device.bseStats.localCapsTX.queueKeyInvalid.Add(1)
			}
			p.pending = nil
			return
		}
		err := peer.sendBSEBuffers(s.key, s.buffers, nil, s.caps, s.admit)
		var retry *bse.RetryError
		if errors.As(err, &retry) {
			peer.armBSEService(s, retry.Delay)
			return
		}
		p.pending = nil
		if err == nil {
			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketSent()
		} else {
			peer.device.log.Verbosef("%v - BSE deferred service dropped: %v", peer, err)
		}
	})
}

func (peer *Peer) cancelBSEService() {
	p := &peer.bseService
	p.Lock()
	defer p.Unlock()
	if p.pending != nil {
		p.pending.timer.Stop()
		if p.pending.caps {
			peer.device.bseStats.localCapsTX.queueCancelled.Add(1)
		}
		p.pending = nil
	}
}
