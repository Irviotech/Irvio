// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

type PacketHoldStats struct {
	QueueAgeSamples, QueueAgeNanoseconds, QueueAgeMaxNanoseconds, QueueAgeUnavailable uint64
	QueueAgeOverflow                                                                  bool
	TransferredPackets                                                                uint64
	DroppedPackets                                                                    uint64
	ExpiredBatches                                                                    uint64
	ReadyForExitPackets                                                               uint64
	// Subset of TransferredPackets discarded by the worker before invoking Send.
	DroppedBeforeSendPackets uint64
	// Subset of DroppedPackets discarded by the episode's independent lifetime timer.
	WatchdogDroppedPackets uint64
}

func (d *SendDomain) HoldingStats() PacketHoldStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.holdStats
}

// PacketHold owns one domain's bounded useful batch; it never holds a network/key lock.
type PacketHold struct {
	enqueued        []time.Time
	self            *PacketHold
	owner           *ReservedEpisode
	until           time.Time
	packets         [][]byte
	done            chan struct{}
	timer           *time.Timer
	closed          bool
	exitEligible    bool
	exitPackets     [][]byte
	timerGeneration uint64
	timerAfter      func(time.Duration, func()) *time.Timer
}

// HoldPackets requires pre-reserved Q; a competing hold must send immediately or drop.
func (e *ReservedEpisode) HoldPackets(packets [][]byte, duration time.Duration) (*PacketHold, error) {
	return e.holdPackets(packets, duration, time.AfterFunc)
}

func (e *ReservedEpisode) holdPackets(packets [][]byte, duration time.Duration, after func(time.Duration, func()) *time.Timer) (*PacketHold, error) {
	return e.holdPacketsMode(packets, duration, after, false)
}

func (e *ReservedEpisode) HoldPacketsWithExit(packets [][]byte, duration time.Duration) (*PacketHold, error) {
	return e.holdPacketsMode(packets, duration, time.AfterFunc, true)
}

func (e *ReservedEpisode) holdPacketsMode(packets [][]byte, duration time.Duration, after func(time.Duration, func()) *time.Timer, allowExit bool) (*PacketHold, error) {
	if e == nil || e.domain == nil || len(packets) == 0 || len(packets) > MaxRecords {
		return nil, ErrReservation
	}
	d := e.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if !e.validLocked() || d.held != nil || d.exitHeld != nil || allowExit && e.exitLeft == 0 || duration <= 0 || duration > e.episode.maxHold || duration > e.holdLeft {
		return nil, ErrReservation
	}
	total := 0
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > 65535 || len(packet) > 256*1024-total {
			return nil, ErrReservation
		}
		total += len(packet)
	}
	owned := make([][]byte, len(packets))
	for i, p := range packets {
		owned[i] = append([]byte(nil), p...)
	}
	now, err := d.sampleClockLocked(e.clock)
	if err != nil {
		for _, packet := range owned {
			clear(packet)
		}
		return nil, err
	}
	until := now.Add(duration)
	if until.After(e.start.Add(e.episode.slots[len(e.episode.slots)-1].After + e.episode.maxHold)) {
		return nil, ErrSchedule
	}
	if err := d.budget.BeginHolding(e.reservation, until, now); err != nil {
		return nil, err
	}
	h := &PacketHold{owner: e, until: until, packets: owned, done: make(chan struct{}), exitEligible: allowExit, timerGeneration: 1, timerAfter: after}
	for range owned {
		h.enqueued = append(h.enqueued, now)
	}
	h.self = h
	e.holdLeft -= duration
	d.held = h
	h.armTimerLocked(duration)
	return h, nil
}

func (h *PacketHold) armTimerLocked(duration time.Duration) {
	if h.timerAfter == nil {
		return
	}
	generation := h.timerGeneration
	h.timer = h.timerAfter(duration, func() {
		d := h.owner.domain
		d.mu.Lock()
		defer d.mu.Unlock()
		if !h.closed && h.timerGeneration == generation {
			now, err := d.sampleClockLocked(h.owner.clock)
			if err == nil {
				_ = h.yieldLocked(now)
			}
		}
	})
}

// Done closes after transfer, exit handoff or drop, including independent expiry.
func (h *PacketHold) Done() <-chan struct{} {
	h.owner.domain.mu.Lock()
	defer h.owner.domain.mu.Unlock()
	return h.done
}

// Take ends Q before synchronous preparation; callers must not queue another intentional wait.
func (h *PacketHold) Take() ([][]byte, error) {
	return h.takePrefix(0)
}

// TakePrefix transfers a prefix without ending funded holding or extending the remainder's deadline.
func (h *PacketHold) TakePrefix(count int) ([][]byte, error) {
	if count <= 0 {
		return nil, ErrReservation
	}
	return h.takePrefix(count)
}

func (h *PacketHold) takePrefix(count int) ([][]byte, error) {
	if h == nil || h.owner == nil || h.self != h {
		return nil, ErrReservation
	}
	d := h.owner.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if h.closed || d.held != h {
		return nil, ErrReservation
	}
	if count > len(h.packets) {
		return nil, ErrReservation
	}
	now, err := d.sampleClockLocked(h.owner.clock)
	if err != nil {
		return nil, err
	}
	if !now.Before(h.until) {
		if err := h.yieldLocked(now); err != nil {
			return nil, err
		}
		return nil, ErrHoldDeadline
	}
	if count > 0 && count < len(h.packets) {
		h.owner.progressivePrepared = h.owner.progressiveExitOwner
		packets := append([][]byte(nil), h.packets[:count]...)
		h.observeQueueAgeLocked(now, count)
		clear(h.packets[:count])
		h.packets = h.packets[count:]
		d.holdStats.TransferredPackets += uint64(count)
		return packets, nil
	}
	packets := h.packets
	if err := h.finishLocked(now, true); err != nil {
		return nil, err
	}
	h.owner.progressivePrepared = h.owner.progressiveExitOwner
	return packets, nil
}

func (h *PacketHold) finishLocked(now time.Time, transfer bool) error {
	return h.finishOwnedLocked(now, transfer, false)
}

func (h *PacketHold) yieldLocked(now time.Time) error {
	return h.finishOwnedLocked(now, false, h.exitEligible)
}

func (h *PacketHold) finishOwnedLocked(now time.Time, transfer, retain bool) error {
	if h.closed {
		return nil
	}
	if h.owner.domain.held != h || h.self != h {
		return ErrReservation
	}
	err := h.owner.domain.budget.EndHolding(now)
	if err != nil && err != ErrHoldDeadline {
		return err
	}
	stats := &h.owner.domain.holdStats
	h.observeQueueAgeLocked(now, len(h.packets))
	if retain {
		if !now.Before(h.until) {
			stats.ExpiredBatches++
		}
		h.exitPackets = h.packets
		h.owner.domain.exitHeld = h
		stats.ReadyForExitPackets += uint64(len(h.packets))
	} else if transfer {
		stats.TransferredPackets += uint64(len(h.packets))
	} else {
		stats.DroppedPackets += uint64(len(h.packets))
		if !now.Before(h.until) {
			stats.ExpiredBatches++
		}
		for _, p := range h.packets {
			clear(p)
		}
	}
	h.packets = nil
	h.closed = true
	h.owner.domain.held = nil
	if h.timer != nil {
		h.timer.Stop()
	}
	close(h.done)
	return nil
}

// TakeExit transfers a displaced batch once; the caller must submit immediately or clear it.
func (h *PacketHold) TakeExit() ([][]byte, error) {
	if h == nil || h.owner == nil || h.self != h {
		return nil, ErrReservation
	}
	d := h.owner.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.exitHeld != h || !h.owner.validLocked() || len(h.exitPackets) == 0 {
		return nil, ErrReservation
	}
	packets := h.exitPackets
	h.owner.progressivePrepared = h.owner.progressiveExitOwner
	h.exitPackets = nil
	d.exitHeld = nil
	d.holdStats.TransferredPackets += uint64(len(packets))
	return packets, nil
}

func (h *PacketHold) discardExitLocked() {
	if h.owner.domain.exitHeld != h {
		return
	}
	h.owner.domain.holdStats.DroppedPackets += uint64(len(h.exitPackets))
	for _, packet := range h.exitPackets {
		clear(packet)
	}
	h.exitPackets = nil
	h.owner.domain.exitHeld = nil
}
