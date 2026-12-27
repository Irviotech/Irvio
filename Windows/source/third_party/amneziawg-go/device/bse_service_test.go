// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBSECapsWindow(t *testing.T) {
	var w bseCapsWindow
	start := time.Unix(100, 0)
	for i := 0; i < 3; i++ {
		if !w.allow(start.Add(time.Duration(i) * time.Second)) {
			t.Fatal("initial allowance")
		}
	}
	if w.allow(start.Add(9 * time.Second)) {
		t.Fatal("window exceeded")
	}
	if w.allow(start.Add(time.Second)) {
		t.Fatal("backwards clock accepted")
	}
	if !w.allow(start.Add(10 * time.Second)) {
		t.Fatal("old event not expired")
	}
	if w.allow(start.Add(10 * time.Second)) {
		t.Fatal("sliding window reset")
	}
}

func TestBSECapsWindowConcurrent(t *testing.T) {
	var w bseCapsWindow
	var accepted atomic.Int32
	var wg sync.WaitGroup
	now := time.Now()
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w.allow(now) {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 3 {
		t.Fatal("non-atomic service gate", accepted.Load())
	}
}

func TestBSECapsWithoutUserTraffic(t *testing.T) {
	pair := genTestPair(t, true, "s4", "12")
	fixture, _ := bseLifecyclePeer(t)
	var peers [2]*Peer
	for i := range pair {
		peers[i] = pair[i].dev.LookupPeer(pair[i^1].dev.staticIdentity.publicKey)
		peers[i].keypairs.Lock()
		peers[i].keypairs.bseLocal = fixture.keypairs.bseLocal
		peers[i].keypairs.bseOuterLimit = 1500
		peers[i].keypairs.Unlock()
	}
	if err := peers[0].SendHandshakeInitiation(false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for i, p := range peers {
		for {
			key := p.keypairs.Current()
			if key != nil && key.bseCaps != nil {
				if _, ok := key.bseCaps.Remote(); ok {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("no idle capability announcement", i)
			}
			time.Sleep(time.Millisecond)
		}
		for n := 0; n < 10; n++ {
			p.SendStagedPackets()
		}
		p.bseCapsWindow.mu.Lock()
		count := p.bseCapsWindow.count
		p.bseCapsWindow.mu.Unlock()
		if count != 1 {
			t.Fatal("duplicate initial announcement", count)
		}
		select {
		case <-pair[i].tun.Inbound:
			t.Fatal("caps became user traffic")
		default:
		}
	}
}
