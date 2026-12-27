// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

func (h *PacketHold) appendUntilLocked(now time.Time) (time.Time, bool, error) {
	e, d := h.owner, h.owner.domain
	if !e.validLocked() || !e.progressiveExitOwner || e.scheduleExpired || e.drainRequested || e.progressivePrepared || e.progressivePreparing != e.next || d.exitHeld != nil || !h.exitEligible {
		return time.Time{}, false, ErrReservation
	}
	if !h.closed {
		if d.held != h {
			return time.Time{}, false, ErrReservation
		}
		if !now.Before(h.until) {
			return time.Time{}, false, ErrHoldDeadline
		}
		return h.until, false, nil
	}
	if d.held != nil || len(h.packets) != 0 || len(h.exitPackets) != 0 || h.timerGeneration == ^uint64(0) || e.next >= len(e.episode.slots) {
		return time.Time{}, false, ErrReservation
	}
	until := now.Add(e.episode.maxHold)
	end := e.start.Add(e.episode.slots[len(e.episode.slots)-1].After + e.episode.maxHold)
	if end.Before(until) {
		until = end
	}
	if !e.episode.deadline.IsZero() && e.episode.deadline.Before(until) {
		until = e.episode.deadline
	}
	if !until.After(now) || !e.start.Add(e.episode.slots[e.next].After).Before(until) {
		return time.Time{}, false, ErrHoldDeadline
	}
	return until, true, nil
}

// AppendWindow is an advisory copy; AppendProgressive revalidates ownership before accepting it.
type AppendWindow struct {
	FirstSlot  int
	TotalSlots int
	Slots      []Slot
}

func (h *PacketHold) ProgressiveAppendWindow() (AppendWindow, bool) {
	if h == nil || h.self != h || h.owner == nil {
		return AppendWindow{}, false
	}
	e, d := h.owner, h.owner.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sampleClockLocked(e.clock)
	if err != nil {
		return AppendWindow{}, false
	}
	until, _, err := h.appendUntilLocked(now)
	if err != nil {
		return AppendWindow{}, false
	}
	first := e.next
	for i := first; i < len(e.progressiveCounts); i++ {
		if e.progressiveCounts[i] > 0 {
			first = i + 1
		}
	}
	end := first
	for end < len(e.episode.slots) && e.start.Add(e.episode.slots[end].After).Before(until) {
		end++
	}
	if first == end {
		return AppendWindow{}, false
	}
	return AppendWindow{first, len(e.episode.slots), append([]Slot(nil), e.episode.slots[first:end]...)}, true
}

// AppendProgressive preserves open deadlines and separately funds holding when an empty queue reopens.
func (h *PacketHold) AppendProgressive(packets [][]byte, counts []int, exitCost uint64) error {
	if h == nil || h.self != h || h.owner == nil || len(packets) == 0 {
		return ErrReservation
	}
	e := h.owner
	d := e.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(counts) != len(e.progressiveCounts) || len(packets) > MaxRecords-e.progressiveTotal || exitCost == 0 {
		return ErrSchedule
	}
	now, err := d.sampleClockLocked(e.clock)
	if err != nil {
		return err
	}
	until, reopen, err := h.appendUntilLocked(now)
	if err != nil {
		return err
	}
	last := e.next - 1
	for i := e.next; i < len(e.progressiveCounts); i++ {
		if e.progressiveCounts[i] > 0 {
			last = i
		}
	}
	total := 0
	for i, count := range counts {
		if count < 0 || count > len(packets)-total {
			return ErrSchedule
		}
		if count > 0 && (i <= last || !e.start.Add(e.episode.slots[i].After).Before(until)) {
			return ErrSchedule
		}
		total += count
	}
	if total != len(packets) {
		return ErrSchedule
	}
	bytes := 0
	for _, packet := range h.packets {
		bytes += len(packet)
	}
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > 65535 || len(packet) > 256*1024-bytes {
			return ErrSchedule
		}
		bytes += len(packet)
	}
	if reopen {
		if err := d.budget.growAndBeginHolding(e.reservation, exitCost, until, now); err != nil {
			return err
		}
		h.until, h.closed, h.done = until, false, make(chan struct{})
		h.timerGeneration++
		d.held = h
		h.armTimerLocked(until.Sub(now))
	} else if err := d.budget.GrowReservation(e.reservation, exitCost, now); err != nil {
		return err
	}
	for _, packet := range packets {
		h.packets = append(h.packets, append([]byte(nil), packet...))
		h.enqueued = append(h.enqueued, now)
	}
	for i, count := range counts {
		e.progressiveCounts[i] += count
	}
	e.progressiveTotal += total
	e.exitLeft += exitCost
	return nil
}
