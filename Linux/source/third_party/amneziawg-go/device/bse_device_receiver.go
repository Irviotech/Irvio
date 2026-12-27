// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"
	"math"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

type bseDeviceReceiver struct {
	reassembly *bse.Reassembler
	nextID     uint64
	stop, done chan struct{}
	once       sync.Once
}

// newBSEReceiveContext runs while the peer's Keypairs lock is held.
func (device *Device) newBSEReceiveContext(peerID *uint64) (*bseReceiveContext, error) {
	device.bseReceiveMu.Lock()
	defer device.bseReceiveMu.Unlock()
	if device.isClosed() {
		return nil, errors.New("BSE device closed")
	}
	r := device.bseReceiver
	if r == nil {
		reassembly, err := bse.NewReassembler(1024, 4<<20, 65535)
		if err != nil {
			return nil, err
		}
		r = &bseDeviceReceiver{reassembly: reassembly, stop: make(chan struct{}), done: make(chan struct{})}
		device.bseReceiver = r
		go r.run()
	}
	needed := uint64(1)
	if *peerID == 0 {
		needed++
	}
	if r.nextID > math.MaxUint64-needed {
		return nil, errors.New("BSE generation space exhausted")
	}
	if *peerID == 0 {
		r.nextID++
		*peerID = r.nextID
	}
	r.nextID++
	return &bseReceiveContext{*peerID, r.nextID, 65535, r.reassembly}, nil
}

// The periodic sweep releases expired storage even when transport traffic stops.
func (r *bseDeviceReceiver) run() {
	defer close(r.done)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			r.reassembly.Sweep(now)
		case <-r.stop:
			return
		}
	}
}

func (device *Device) closeBSEReceiver() {
	device.bseReceiveMu.Lock()
	r := device.bseReceiver
	device.bseReceiveMu.Unlock()
	if r != nil {
		r.once.Do(func() { close(r.stop) })
		<-r.done
	}
}
