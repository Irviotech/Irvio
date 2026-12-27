// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

// bseCapsWindow persists across key changes and never stores peer key material.
type bseCapsWindow struct {
	mu    sync.Mutex
	times [3]time.Time
	count int
	last  time.Time
}

func (w *bseCapsWindow) allow(now time.Time) bool {
	return w.allowN(now, 1)
}

func (w *bseCapsWindow) allowN(now time.Time, count int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if count < 1 || count > len(w.times) {
		return false
	}
	if !w.last.IsZero() && now.Before(w.last) {
		return false
	}
	w.last = now
	n := 0
	for i := 0; i < w.count; i++ {
		if now.Sub(w.times[i]) < 10*time.Second {
			w.times[n] = w.times[i]
			n++
		}
	}
	w.count = n
	if n+count > len(w.times) {
		return false
	}
	for i := 0; i < count; i++ {
		w.times[n+i] = now
	}
	w.count += count
	return true
}

// sendFirstBSECaps is driven by transport readiness, never by received RX_CAPS.
func (peer *Peer) sendFirstBSECaps(key *Keypair) {
	if key.bseCaps == nil || key.bsePacketizer == nil {
		return
	}
	if !peer.capsBSEPathReady(key) {
		peer.device.bseStats.localCapsTX.preclaimPath.Add(1)
		return
	}
	local, ok := peer.claimBSECaps(key)
	if !ok {
		return
	}
	packet, err := key.bsePacketizer.Announcement(local)
	if err != nil {
		return
	}
	peer.sendBSEPlan(key, []bse.Datagram{packet}, false, true)
}
