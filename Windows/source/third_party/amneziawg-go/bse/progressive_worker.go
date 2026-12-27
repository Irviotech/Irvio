// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"context"
	"time"
)

// RunProgressiveHeldWithExit consumes whole-packet prefixes without releasing the remainder's holding.
func (e *ReservedEpisode) RunProgressiveHeldWithExit(ctx context.Context, held *PacketHold, counts []int, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), exit func(context.Context, [][]byte) error) error {
	return e.runProgressiveHeld(ctx, held, counts, prepare, exit, e.workerClock(), e.waitHeldSlot)
}

func (e *ReservedEpisode) runProgressiveHeld(ctx context.Context, held *PacketHold, counts []int, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), exit func(context.Context, [][]byte) error, clock func() time.Time, wait func(context.Context, <-chan struct{}, <-chan struct{}, time.Time) error) error {
	if ctx == nil || prepare == nil || exit == nil || clock == nil || wait == nil {
		return ErrReservation
	}
	counts, total, err := e.claimProgressiveHeld(held, counts)
	if err != nil {
		return err
	}
	return e.runClaimedProgressiveHeld(ctx, held, counts, total, prepare, exit, clock, wait)
}

// StartProgressiveHeldWithExit claims ownership before launching; done runs once after cleanup.
func (e *ReservedEpisode) StartProgressiveHeldWithExit(ctx context.Context, held *PacketHold, counts []int, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), exit func(context.Context, [][]byte) error, done func(error)) error {
	return e.startProgressiveHeld(ctx, held, counts, prepare, exit, done, e.workerClock(), e.waitHeldSlot, func(run func()) { go run() })
}

// EnqueueProgressiveHeldWithExit transfers execution once; rejection cancels the claimed grant without calling done.
func (e *ReservedEpisode) EnqueueProgressiveHeldWithExit(ctx context.Context, held *PacketHold, counts []int, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), exit func(context.Context, [][]byte) error, done func(error), enqueue func(func()) bool) error {
	if enqueue == nil {
		return ErrReservation
	}
	accepted := false
	err := e.startProgressiveHeld(ctx, held, counts, prepare, exit, done, e.workerClock(), e.waitHeldSlot, func(run func()) { accepted = enqueue(run) })
	if err != nil {
		return err
	}
	if !accepted {
		_ = e.Cancel()
		return ErrSchedule
	}
	return nil
}

func (e *ReservedEpisode) startProgressiveHeld(ctx context.Context, held *PacketHold, counts []int, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), exit func(context.Context, [][]byte) error, done func(error), clock func() time.Time, wait func(context.Context, <-chan struct{}, <-chan struct{}, time.Time) error, launch func(func())) error {
	if ctx == nil || prepare == nil || exit == nil || done == nil || clock == nil || wait == nil || launch == nil {
		return ErrReservation
	}
	counts, total, err := e.claimProgressiveHeld(held, counts)
	if err != nil {
		return err
	}
	launch(func() { done(e.runClaimedProgressiveHeld(ctx, held, counts, total, prepare, exit, clock, wait)) })
	return nil
}

func (e *ReservedEpisode) claimProgressiveHeld(held *PacketHold, counts []int) ([]int, int, error) {
	if e == nil || e.domain == nil || held == nil || held.self != held || held.owner != e || !held.exitEligible {
		return nil, 0, ErrReservation
	}
	counts = append([]int(nil), counts...)
	total := 0
	for _, count := range counts {
		if count < 0 || count > MaxRecords-total {
			return nil, 0, ErrSchedule
		}
		total += count
	}
	d := e.domain
	d.mu.Lock()
	valid := e.validLocked() && !e.running && !e.progressiveExitOwner && e.next == 0 && (d.held == held || d.exitHeld == held) && len(counts) == len(e.episode.slots) && total == len(held.packets)+len(held.exitPackets)
	if valid {
		e.progressiveExitOwner = true
		e.progressiveCounts = counts
		e.progressiveTotal = total
	}
	d.mu.Unlock()
	if !valid {
		return nil, 0, ErrReservation
	}
	return counts, total, nil
}

func (e *ReservedEpisode) runClaimedProgressiveHeld(ctx context.Context, held *PacketHold, counts []int, total int, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), exit func(context.Context, [][]byte) error, clock func() time.Time, wait func(context.Context, <-chan struct{}, <-chan struct{}, time.Time) error) error {
	d := e.domain
	index, delivered := 0, 0
	failedSend := false
	var unsent [][]byte
	defer func() {
		for _, packet := range unsent {
			clear(packet)
		}
	}()
	return e.runWithFailure(ctx, func(ctx context.Context, slot Slot) (PreparedSlot, error) {
		d.mu.Lock()
		if e.drainRequested {
			d.mu.Unlock()
			return PreparedSlot{}, ErrHoldDeadline
		}
		count := e.progressiveCounts[index]
		index++
		e.progressivePreparing = index
		d.mu.Unlock()
		var packets [][]byte
		if count > 0 {
			var err error
			packets, err = held.TakePrefix(count)
			if err != nil {
				d.mu.Lock()
				handedOff := (err == ErrReservation || err == ErrHoldDeadline) && d.exitHeld == held && e.validLocked() && len(held.exitPackets) > 0
				d.mu.Unlock()
				// A funded displacement can race a ready slot before the holding deadline.
				if handedOff {
					return PreparedSlot{}, ErrHoldDeadline
				}
				return PreparedSlot{}, err
			}
		}
		p, err := prepare(ctx, slot, packets)
		send, release := p.Send, p.Release
		attempted := false
		if send != nil {
			p.Send = func() error {
				attempted = true
				err := send()
				if err == nil {
					delivered += len(packets)
				} else {
					failedSend = true
				}
				return err
			}
		}
		p.Release = func() {
			if release != nil {
				release()
			}
			if len(packets) > 0 && !attempted {
				unsent = packets
			} else {
				for _, packet := range packets {
					clear(packet)
				}
				d.mu.Lock()
				e.progressivePrepared = false
				d.mu.Unlock()
			}
		}
		return p, err
	}, clock, func(ctx context.Context, done <-chan struct{}, due time.Time) error {
		var holdDone <-chan struct{}
		d.mu.Lock()
		if d.held == held || d.exitHeld == held || e.drainRequested {
			holdDone = held.done
		}
		d.mu.Unlock()
		return wait(ctx, done, holdDone, due)
	}, func(cause error) error {
		defer func() {
			if len(unsent) > 0 {
				d.mu.Lock()
				d.holdStats.DroppedBeforeSendPackets += uint64(len(unsent))
				d.mu.Unlock()
			}
		}()
		if ctx.Err() != nil {
			return cause
		}
		d.mu.Lock()
		if e.drainRequested && cause == ErrHoldDeadline && delivered == e.progressiveTotal && len(unsent) == 0 && !failedSend {
			d.mu.Unlock()
			return nil
		}
		if e.scheduleExpired && cause == ErrReservation {
			cause = ErrHoldDeadline
		}
		if e.scheduleExpired && cause == ErrHoldDeadline && e.progressiveTotal > 0 && delivered == e.progressiveTotal && len(unsent) == 0 && !failedSend {
			d.mu.Unlock()
			return ErrCoverTailExpired
		}
		if d.held == held {
			now, err := d.sampleClockLocked(clock)
			if err != nil {
				d.mu.Unlock()
				return err
			}
			if err := held.yieldLocked(now); err != nil {
				d.mu.Unlock()
				return cause
			}
		}
		d.mu.Unlock()
		packets, err := held.TakeExit()
		if cause == ErrHoldDeadline && len(unsent) > 0 {
			packets = append(unsent, packets...)
			unsent = nil
		} else if err != nil {
			return cause
		}
		defer func() {
			for _, packet := range packets {
				clear(packet)
			}
		}()
		if err := exit(ctx, packets); err != nil {
			return err
		}
		// A successful remainder exit does not erase a prior prepared-prefix failure.
		if cause != ErrHoldDeadline {
			return cause
		}
		return nil
	})
}
