// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

// AppendForExit joins a live or unclaimed exit suffix without reopening holding or extending Q.
func (h *PacketHold) AppendForExit(packets [][]byte, exitCost uint64) error {
	if h == nil || h.self != h || h.owner == nil || h.owner.domain == nil {
		return ErrReservation
	}
	e, d := h.owner, h.owner.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if !e.validLocked() || !e.progressiveExitOwner || e.scheduleExpired || !h.exitEligible {
		return ErrReservation
	}
	pendingExit := h.closed && d.exitHeld == h && len(h.exitPackets) > 0
	if !pendingExit && (e.drainRequested || h.closed || d.held != h || d.exitHeld != nil) {
		return ErrReservation
	}
	now, err := d.sampleClockLocked(e.clock)
	if err != nil {
		return err
	}
	if !pendingExit && !now.Before(h.until) {
		return ErrHoldDeadline
	}
	if pendingExit && !now.Before(e.start.Add(e.episode.slots[len(e.episode.slots)-1].After+e.episode.maxHold)) {
		return ErrHoldDeadline
	}
	if len(packets) == 0 || len(packets) > MaxRecords-e.progressiveTotal || exitCost == 0 || exitCost > ^uint64(0)-e.exitLeft {
		return ErrSchedule
	}
	bytes := 0
	for _, packet := range h.packets {
		bytes += len(packet)
	}
	for _, packet := range h.exitPackets {
		bytes += len(packet)
	}
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > 65535 || len(packet) > 256*1024-bytes {
			return ErrSchedule
		}
		bytes += len(packet)
	}
	if err := d.budget.GrowReservation(e.reservation, exitCost, now); err != nil {
		return err
	}
	for _, packet := range packets {
		owned := append([]byte(nil), packet...)
		if pendingExit {
			h.exitPackets = append(h.exitPackets, owned)
		} else {
			h.packets = append(h.packets, owned)
			h.enqueued = append(h.enqueued, now)
		}
	}
	e.progressiveTotal += len(packets)
	e.exitLeft += exitCost
	e.drainRequested = true
	if pendingExit {
		d.holdStats.ReadyForExitPackets += uint64(len(packets))
		return nil
	}
	return h.yieldLocked(now)
}
