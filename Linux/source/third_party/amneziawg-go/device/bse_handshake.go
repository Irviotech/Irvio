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

var errBSEHandshakeStale = errors.New("BSE handshake no longer active")

type bsePendingHandshake struct {
	sync.Mutex
	pending *bseHandshakeSubmit
}

type bseHandshakeSubmit struct {
	buffers  [][]byte
	index    uint32
	response bool
	deadline time.Time
	timer    *time.Timer
	pinned   bool
	created  time.Time
	key      *Keypair
}

// Handshake deferral waits for keys, not a ready useful-IP shaping interval (RFC 10.4).
func (peer *Peer) sendBSEHandshake(buffers [][]byte, index uint32, response bool) error {
	if peer.device.bseSendDomain.Load() == nil {
		return peer.SendBuffers(buffers)
	}
	p := &peer.bseHandshake
	p.Lock()
	defer p.Unlock()
	if p.pending != nil {
		p.pending.timer.Stop()
		p.pending = nil
	}
	s := &bseHandshakeSubmit{buffers: buffers, index: index, response: response, deadline: time.Now().Add(500 * time.Millisecond)}
	err := peer.submitBSEHandshake(s)
	var retry *bse.RetryError
	if !errors.As(err, &retry) {
		return err
	}
	total := 0
	for _, buf := range buffers {
		if len(buf) > 65536-total {
			return bse.ErrBudget
		}
		total += len(buf)
	}
	if len(buffers) > 256 {
		return bse.ErrBudget
	}
	s.buffers = make([][]byte, len(buffers))
	for i, buf := range buffers {
		s.buffers[i] = append([]byte(nil), buf...)
	}
	p.pending = s
	peer.armBSEHandshake(s, retry.Delay)
	return nil
}

// Generation locks remain held through admission and Bind so stale bytes cannot escape.
func (peer *Peer) submitBSEHandshake(s *bseHandshakeSubmit) error {
	if !peer.timersActive() {
		return errBSEHandshakeStale
	}
	if !s.response {
		peer.handshake.mutex.RLock()
		defer peer.handshake.mutex.RUnlock()
		if peer.handshake.state != handshakeInitiationCreated || peer.handshake.localIndex != s.index {
			return errBSEHandshakeStale
		}
		if s.pinned && !s.created.Equal(peer.handshake.lastSentHandshake) {
			return errBSEHandshakeStale
		}
		s.created = peer.handshake.lastSentHandshake
	} else {
		peer.keypairs.RLock()
		defer peer.keypairs.RUnlock()
		key := peer.keypairs.next.Load()
		if key == nil || key.localIndex != s.index || time.Since(key.created) >= peer.device.keychainExpireTime() || key.sendNonce.Load() >= RejectAfterMessages {
			return errBSEHandshakeStale
		}
		if s.pinned && s.key != key {
			return errBSEHandshakeStale
		}
		s.key = key
	}
	s.pinned = true
	return peer.SendBuffers(s.buffers)
}

func (peer *Peer) armBSEHandshake(s *bseHandshakeSubmit, delay time.Duration) {
	delay = max(delay, time.Millisecond)
	if time.Now().Add(delay).After(s.deadline) {
		peer.bseHandshake.pending = nil
		peer.device.log.Verbosef("%v - BSE handshake budget deadline", peer)
		return
	}
	s.timer = time.AfterFunc(delay, func() {
		p := &peer.bseHandshake
		p.Lock()
		defer p.Unlock()
		if p.pending != s {
			return
		}
		if !time.Now().Before(s.deadline) || !peer.timersActive() {
			p.pending = nil
			return
		}
		err := peer.submitBSEHandshake(s)
		var retry *bse.RetryError
		if errors.As(err, &retry) {
			peer.armBSEHandshake(s, retry.Delay)
			return
		}
		p.pending = nil
		if err != nil {
			peer.device.log.Verbosef("%v - BSE deferred handshake dropped: %v", peer, err)
		}
	})
}

func (peer *Peer) cancelBSEHandshake() {
	peer.cancelBSEService()
	p := &peer.bseHandshake
	p.Lock()
	defer p.Unlock()
	if p.pending != nil {
		p.pending.timer.Stop()
		p.pending = nil
	}
}
