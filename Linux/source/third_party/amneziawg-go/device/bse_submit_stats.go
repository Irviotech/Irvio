// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"sync/atomic"
)

// BSESubmitStats describes STACK_ESTIMATE submissions, never remote delivery.
type BSESubmitStats struct {
	AttemptedDatagrams, AttemptedOuterBytes, AttemptedCoreCredit uint64
	AcceptedDatagrams, AcceptedOuterBytes, AcceptedCoreCredit    uint64
	FailedBatches                                                uint64
	AttemptedDefenseBytes, AcceptedDefenseBytes                  uint64
	Overflow                                                     bool
}

type bseSubmitCounters struct {
	attemptedDatagrams, attemptedOuter, attemptedCredit atomic.Uint64
	acceptedDatagrams, acceptedOuter, acceptedCredit    atomic.Uint64
	failed                                              atomic.Uint64
	attemptedDefense, acceptedDefense                   atomic.Uint64
	overflow                                            atomic.Bool
}

func (c *bseSubmitCounters) add(counter *atomic.Uint64, n uint64) {
	for {
		old := counter.Load()
		next := old + n
		if n > ^uint64(0)-old {
			next = ^uint64(0)
			c.overflow.Store(true)
		}
		if counter.CompareAndSwap(old, next) {
			return
		}
	}
}

func (c *bseSubmitCounters) snapshot() BSESubmitStats {
	return BSESubmitStats{AttemptedDatagrams: c.attemptedDatagrams.Load(), AttemptedOuterBytes: c.attemptedOuter.Load(), AttemptedCoreCredit: c.attemptedCredit.Load(),
		AcceptedDatagrams: c.acceptedDatagrams.Load(), AcceptedOuterBytes: c.acceptedOuter.Load(), AcceptedCoreCredit: c.acceptedCredit.Load(), FailedBatches: c.failed.Load(), Overflow: c.overflow.Load(),
		AttemptedDefenseBytes: c.attemptedDefense.Load(), AcceptedDefenseBytes: c.acceptedDefense.Load()}
}

// sendObservedBSE runs only at Bind invocation; failed batches may have partially reached the OS.
func (d *Device) sendObservedBSE(buffers [][]byte, endpoint conn.Endpoint, credits []uint64) error {
	return d.sendObservedClass(buffers, endpoint, credits, &d.bseStats.submitBSE)
}

// sendObservedAWG labels the existing handshake/junk/cookie and non-BSE send paths.
func (d *Device) sendObservedAWG(buffers [][]byte, endpoint conn.Endpoint, credits []uint64) error {
	return d.sendObservedClass(buffers, endpoint, credits, &d.bseStats.submitAWG)
}

func (d *Device) sendObservedClass(buffers [][]byte, endpoint conn.Endpoint, credits []uint64, class *bseSubmitCounters) error {
	if d.bseSendDomain.Load() == nil {
		return d.net.bind.Send(buffers, endpoint)
	}
	counters := [2]*bseSubmitCounters{&d.bseStats.submit, class}
	header := uint64(28)
	if endpoint.DstIP().Is6() {
		header = 48
	}
	for _, c := range counters {
		for i, buf := range buffers {
			var credit uint64
			c.add(&c.attemptedDatagrams, 1)
			c.add(&c.attemptedOuter, uint64(len(buf))+header)
			if i < len(credits) {
				credit = credits[i]
				c.add(&c.attemptedCredit, credits[i])
			}
			c.add(&c.attemptedDefense, bse.DefenseCost(uint64(len(buf))+header, credit))
		}
	}
	err := d.net.bind.Send(buffers, endpoint)
	if err != nil {
		for _, c := range counters {
			c.add(&c.failed, 1)
		}
		return err
	}
	for _, c := range counters {
		for i, buf := range buffers {
			var credit uint64
			c.add(&c.acceptedDatagrams, 1)
			c.add(&c.acceptedOuter, uint64(len(buf))+header)
			if i < len(credits) {
				credit = credits[i]
				c.add(&c.acceptedCredit, credits[i])
			}
			c.add(&c.acceptedDefense, bse.DefenseCost(uint64(len(buf))+header, credit))
		}
	}
	return nil
}
