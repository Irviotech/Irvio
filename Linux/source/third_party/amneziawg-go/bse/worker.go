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

// PreparedSlot owns one prepared datagram until Release, including failed submissions.
type PreparedSlot struct {
	OuterBytes uint32
	CoreCredit uint64
	Admit      func() error
	Send       func() error
	Release    func()
}

// Run waits without useful packets; prepare must be bounded and cannot enqueue a later send.
func (e *ReservedEpisode) Run(ctx context.Context, prepare func(context.Context, Slot) (PreparedSlot, error)) error {
	return e.run(ctx, prepare, e.workerClock(), e.waitSlot)
}

// RunHeld replaces the next dummy with the owned batch; later slots retain no useful queue.
func (e *ReservedEpisode) RunHeld(ctx context.Context, held *PacketHold, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error)) error {
	return e.runHeld(ctx, held, prepare, e.workerClock(), e.waitHeldSlot)
}

func (e *ReservedEpisode) runHeld(ctx context.Context, held *PacketHold, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), clock func() time.Time, wait func(context.Context, <-chan struct{}, <-chan struct{}, time.Time) error) error {
	return e.runHeldWithFailure(ctx, held, prepare, clock, wait, nil)
}

// RunHeldWithExit resolves expiry/displacement before cancelling the funded episode.
func (e *ReservedEpisode) RunHeldWithExit(ctx context.Context, held *PacketHold, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), exit func(context.Context, [][]byte) error) error {
	if held == nil || !held.exitEligible || exit == nil {
		return ErrReservation
	}
	return e.runHeldWithFailure(ctx, held, prepare, e.workerClock(), e.waitHeldSlot, func(cause error) error {
		if ctx.Err() != nil {
			return cause
		}
		packets, err := held.TakeExit()
		if err != nil {
			return cause
		}
		defer func() {
			for _, packet := range packets {
				clear(packet)
			}
		}()
		return exit(ctx, packets)
	})
}

func (e *ReservedEpisode) runHeldWithFailure(ctx context.Context, held *PacketHold, prepare func(context.Context, Slot, [][]byte) (PreparedSlot, error), clock func() time.Time, wait func(context.Context, <-chan struct{}, <-chan struct{}, time.Time) error, failure func(error) error) error {
	if held == nil || held.self != held || held.owner != e || prepare == nil || wait == nil {
		return ErrReservation
	}
	first := true
	return e.runWithFailure(ctx, func(ctx context.Context, slot Slot) (PreparedSlot, error) {
		var packets [][]byte
		if first {
			var err error
			packets, err = held.Take()
			if err != nil {
				return PreparedSlot{}, err
			}
			first = false
		}
		p, err := prepare(ctx, slot, packets)
		attempted := false
		send := p.Send
		if send != nil {
			p.Send = func() error {
				attempted = true
				return send()
			}
		}
		release := p.Release
		p.Release = func() {
			if release != nil {
				release()
			}
			for _, packet := range packets {
				clear(packet)
			}
			if len(packets) != 0 && !attempted {
				e.domain.mu.Lock()
				e.domain.holdStats.DroppedBeforeSendPackets += uint64(len(packets))
				e.domain.mu.Unlock()
			}
		}
		return p, err
	}, clock, func(ctx context.Context, done <-chan struct{}, due time.Time) error {
		var holdDone <-chan struct{}
		if first {
			holdDone = held.Done()
		}
		return wait(ctx, done, holdDone, due)
	}, failure)
}

func waitHeldSlot(ctx context.Context, done, holdDone <-chan struct{}, due time.Time) error {
	return waitHeldSlotClock(ctx, done, holdDone, due, time.Now)
}

// workerClock keeps waiting and submission in the admission clock's time domain.
func (e *ReservedEpisode) workerClock() func() time.Time {
	if e == nil {
		return nil
	}
	return e.clock
}

func (e *ReservedEpisode) waitHeldSlot(ctx context.Context, done, holdDone <-chan struct{}, due time.Time) error {
	if e != nil && e.domain != nil {
		return waitHeldSlotChecked(ctx, done, holdDone, due, func() (time.Time, error) {
			e.domain.mu.Lock()
			defer e.domain.mu.Unlock()
			return e.domain.sampleClockLocked(e.workerClock())
		}, waitHeldDelay)
	}
	return waitHeldSlotClock(ctx, done, holdDone, due, e.workerClock())
}

func (e *ReservedEpisode) waitSlot(ctx context.Context, done <-chan struct{}, due time.Time) error {
	return e.waitHeldSlot(ctx, done, nil, due)
}

func waitHeldSlotClock(ctx context.Context, done, holdDone <-chan struct{}, due time.Time, clock func() time.Time) error {
	if ctx == nil || clock == nil {
		return ErrSchedule
	}
	return waitHeldSlotChecked(ctx, done, holdDone, due, func() (time.Time, error) { return clock(), nil }, waitHeldDelay)
}

// waitHeldSlotChecked treats timer wakeup as a hint, not proof that the clock reached due.
func waitHeldSlotChecked(ctx context.Context, done, holdDone <-chan struct{}, due time.Time, clock func() (time.Time, error), wait func(context.Context, <-chan struct{}, <-chan struct{}, time.Duration) error) error {
	if ctx == nil || clock == nil || wait == nil {
		return ErrSchedule
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return ErrReservation
		case <-holdDone:
			return ErrHoldDeadline
		default:
		}
		now, err := clock()
		if err != nil {
			return err
		}
		remaining := due.Sub(now)
		if remaining <= 0 {
			return nil
		}
		if err := wait(ctx, done, holdDone, remaining); err != nil {
			return err
		}
	}
}

func waitHeldDelay(ctx context.Context, done, holdDone <-chan struct{}, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return ErrReservation
	case <-holdDone:
		return ErrHoldDeadline
	case <-timer.C:
		return nil
	}
}

func (e *ReservedEpisode) run(ctx context.Context, prepare func(context.Context, Slot) (PreparedSlot, error), clock func() time.Time, wait func(context.Context, <-chan struct{}, time.Time) error) error {
	return e.runWithFailure(ctx, prepare, clock, wait, nil)
}

func (e *ReservedEpisode) runWithFailure(ctx context.Context, prepare func(context.Context, Slot) (PreparedSlot, error), clock func() time.Time, wait func(context.Context, <-chan struct{}, time.Time) error, failure func(error) error) (result error) {
	if e == nil || e.domain == nil || ctx == nil || prepare == nil || clock == nil || wait == nil {
		return ErrSchedule
	}
	e.domain.mu.Lock()
	if !e.validLocked() || e.running {
		e.domain.mu.Unlock()
		return ErrReservation
	}
	e.running = true
	e.domain.mu.Unlock()
	defer func() {
		if result != nil && failure != nil {
			result = failure(result)
		}
		_ = e.Cancel()
	}()
	for {
		index, slot, due, ok := e.Due()
		if !ok {
			return ErrReservation
		}
		if err := wait(ctx, e.done, due); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.runSlot(ctx, index, slot, prepare, clock); err != nil {
			return err
		}
		if index+1 == len(e.episode.slots) {
			return nil
		}
	}
}

func (e *ReservedEpisode) runSlot(ctx context.Context, index int, slot Slot, prepare func(context.Context, Slot) (PreparedSlot, error), clock func() time.Time) error {
	p, err := prepare(ctx, slot)
	if p.Release != nil {
		defer p.Release()
	}
	if err != nil {
		return err
	}
	if p.Send == nil || p.OuterBytes != slot.OuterBytes {
		return ErrSchedule
	}
	return e.submit(index, DefenseCost(uint64(p.OuterBytes), p.CoreCredit), clock, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.Admit != nil {
			return p.Admit()
		}
		return nil
	}, p.Send)
}

func waitSlot(ctx context.Context, done <-chan struct{}, due time.Time) error {
	return waitHeldSlotClock(ctx, done, nil, due, time.Now)
}
