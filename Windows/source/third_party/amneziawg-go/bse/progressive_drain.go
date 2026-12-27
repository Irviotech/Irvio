// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

// RequestProgressiveExit stops new slots/appends without cancelling the funded remainder exit.
func (h *PacketHold) RequestProgressiveExit() error {
	if h == nil || h.self != h || h.owner == nil || h.owner.domain == nil {
		return ErrReservation
	}
	e, d := h.owner, h.owner.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if !e.validLocked() || !e.progressiveExitOwner || !h.exitEligible {
		return ErrReservation
	}
	if !h.closed {
		now, err := d.sampleClockLocked(e.clock)
		if err != nil {
			return err
		}
		if err := h.yieldLocked(now); err != nil {
			return err
		}
	}
	e.drainRequested = true
	return nil
}
