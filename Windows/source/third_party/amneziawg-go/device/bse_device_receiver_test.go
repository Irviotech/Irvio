// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEDeviceReceiverOwnership(t *testing.T) {
	d := &Device{}
	t.Cleanup(d.closeBSEReceiver)
	var a, b uint64
	one, err := d.newBSEReceiveContext(&a)
	if err != nil {
		t.Fatal(err)
	}
	two, err := d.newBSEReceiveContext(&b)
	if err != nil {
		t.Fatal(err)
	}
	three, err := d.newBSEReceiveContext(&a)
	if err != nil {
		t.Fatal(err)
	}
	if one.reassembly != two.reassembly || one.peerID == two.peerID || one.peerID != three.peerID || one.generation == three.generation {
		t.Fatal("device/generation isolation")
	}
	d.bseReceiveMu.Lock()
	d.bseReceiver.nextID = math.MaxUint64
	d.bseReceiveMu.Unlock()
	if _, err := d.newBSEReceiveContext(&a); err == nil {
		t.Fatal("generation wrapped")
	}
}

func TestBSEDeviceReceiverIdleSweepAndStop(t *testing.T) {
	p, key, ctx, _ := receiveFixture(t)
	ip := receiveIP(false, 1)
	wire := receiveWire(t, bse.Record{Type: bse.Fragment, Body: receiveFragment(1, 0, len(ip), ip[:10])})
	if _, err := p.receiveBSE(key, ctx, wire, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		n, _ := ctx.reassembly.Usage()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle fragment not swept")
		}
		time.Sleep(5 * time.Millisecond)
	}
	p.device.closeBSEReceiver()
	select {
	case <-p.device.bseReceiver.done:
	default:
		t.Fatal("worker remained alive")
	}
}

func TestBSEDeviceReceiverRetirementRaces(t *testing.T) {
	p, key, ctx, _ := receiveFixture(t)
	ip := receiveIP(false, 1)
	wire := receiveWire(t, bse.Record{Type: bse.Fragment, Body: receiveFragment(1, 0, len(ip), ip[:10])})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); p.receiveBSE(key, ctx, wire, time.Now(), 0) }()
	}
	p.device.DeleteKeypair(key)
	wg.Wait()
	if n, _ := ctx.reassembly.Usage(); n != 0 {
		t.Fatal("retired generation reacquired fragment storage")
	}
}
