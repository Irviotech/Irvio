// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"time"
)

var ErrDomainClosed = errors.New("BSE send domain permanently closed")

// FailClosed joins in-flight submission and discards grants without consulting a failed clock.
func (d *SendDomain) FailClosed(cause error) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failClosedLocked(cause)
}

func (d *SendDomain) failClosedLocked(cause error) {
	if d.failure == nil {
		d.failure = errors.Join(ErrDomainClosed, cause)
	}
	b := d.budget
	b.mu.Lock()
	if b.failure == nil {
		b.failure = d.failure
		b.accounting.Faulted = true
		b.tokens, b.reserved, b.remainder = 0, 0, 0
		b.hold = nil
	}
	b.mu.Unlock()
	if h := d.held; h != nil {
		h.observeQueueAgeLocked(time.Time{}, len(h.packets))
		d.holdStats.DroppedPackets += uint64(len(h.packets))
		for _, packet := range h.packets {
			clear(packet)
		}
		h.packets = nil
		h.closed = true
		if h.timer != nil {
			h.timer.Stop()
		}
		close(h.done)
		d.held = nil
	}
	if d.exitHeld != nil {
		d.exitHeld.discardExitLocked()
	}
	for e := range d.episodes {
		if e.idleReservation != nil {
			e.idleReservation.owner.release(e.idleReservation)
		}
		e.closed = true
		close(e.done)
		if e.timer != nil {
			e.timer.Stop()
		}
		delete(d.episodes, e)
	}
}
