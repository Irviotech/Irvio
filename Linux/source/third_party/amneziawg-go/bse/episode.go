// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

const maxReservedEpisodes = 64

// ReadinessLoss records the readiness state at cancellation, not its external root cause.
type ReadinessLoss struct {
	KeyUnavailable, PathUnconfirmed bool
}

type PolicyCancellation uint8

const (
	NoPolicyCancellation PolicyCancellation = iota
	CongestionCancellation
	IdlePreemptionCancellation
)

// ReservedEpisode owns a single-use ledger grant, not useful packet holding permission.
type ReservedEpisode struct {
	self                 *ReservedEpisode
	domain               *SendDomain
	reservation          *Reservation
	episode              Episode
	start                time.Time
	next                 int
	closed               bool
	timer                *time.Timer
	done                 chan struct{}
	running              bool
	progressiveExitOwner bool
	progressivePrepared  bool
	progressiveCounts    []int
	progressiveTotal     int
	progressivePreparing int
	scheduleExpired      bool
	readinessCancelled   bool
	readinessLoss        ReadinessLoss
	policyCancellation   PolicyCancellation
	drainRequested       bool
	holdLeft             time.Duration
	exitLeft             uint64
	idleReservation      *idleReservation
	clock                func() time.Time
}

// AdmitEpisode reserves the whole plan; Idle also reserves the domain's absolute quota.
func (d *SendDomain) AdmitEpisode(e Episode, holding time.Duration, exitBytes uint64) (*ReservedEpisode, error) {
	return d.admitEpisode(e, holding, exitBytes, time.Now, time.AfterFunc)
}

func (d *SendDomain) admitEpisode(e Episode, holding time.Duration, exitBytes uint64, clock func() time.Time, after func(time.Duration, func()) *time.Timer) (*ReservedEpisode, error) {
	if d == nil || clock == nil || e.mode != Active && e.mode != Bulk && e.mode != Idle || len(e.slots) == 0 || len(e.slots) > maxEpisodeSlots || e.maxHold <= 0 || e.maxHold > 8*time.Millisecond {
		return nil, ErrSchedule
	}
	var previous time.Duration
	for _, s := range e.slots {
		if s.After < previous || s.After > maxEpisodeTime || s.OuterBytes == 0 || s.OuterBytes > 65535 {
			return nil, ErrSchedule
		}
		previous = s.After
	}
	e.slots = append([]Slot(nil), e.slots...)
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.episodes) >= maxReservedEpisodes {
		return nil, ErrSchedule
	}
	now, err := d.sampleClockLocked(clock)
	if err != nil {
		return nil, err
	}
	if !e.deadline.IsZero() && (!now.Add(e.slots[len(e.slots)-1].After).Before(e.deadline) || !now.Add(holding).Before(e.deadline)) {
		return nil, ErrSchedule
	}
	if e.mode == Idle && (d.idle == nil || e.idleRate != d.idle.rate || holding != 0 || exitBytes != 0) {
		return nil, ErrSchedule
	}
	if e.mode == Idle && (d.held != nil || d.exitHeld != nil) {
		return nil, ErrSchedule
	}
	if d.held != nil && !now.Before(d.held.until) {
		if err := d.held.yieldLocked(now); err != nil {
			return nil, err
		}
	}
	state, err := d.budget.State(now)
	if err != nil {
		return nil, err
	}
	cost, err := e.ReservationCost(state.CapacityBytesPerSecond, holding, exitBytes)
	if err != nil {
		return nil, err
	}
	r, err := d.budget.Reserve(cost, now)
	if err != nil {
		return nil, err
	}
	var idle *idleReservation
	if e.mode == Idle {
		idle, err = d.idle.reserve(cost, now)
		if err != nil {
			_ = d.budget.Release(r)
			return nil, err
		}
	}
	owned := &ReservedEpisode{domain: d, reservation: r, episode: e, start: now, done: make(chan struct{}), holdLeft: holding, exitLeft: exitBytes, clock: clock}
	owned.idleReservation = idle
	owned.self = owned
	if d.episodes == nil {
		d.episodes = make(map[*ReservedEpisode]struct{})
	}
	d.episodes[owned] = struct{}{}
	if after != nil {
		timeout := e.slots[len(e.slots)-1].After + e.maxHold
		if !e.deadline.IsZero() {
			timeout = min(timeout, e.deadline.Sub(now))
		}
		owned.timer = after(timeout, owned.expire)
	}
	return owned, nil
}

func (e *ReservedEpisode) expire() {
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	if e.validLocked() && e.progressiveExitOwner {
		if h := e.domain.held; h != nil && h.owner == e {
			now, err := e.domain.sampleClockLocked(e.clock)
			if err != nil {
				return
			}
			if err := h.yieldLocked(now); err != nil {
				_ = e.cancelLocked()
				return
			}
		}
		if h := e.domain.exitHeld; e.progressivePrepared || h != nil && h.owner == e {
			// The registered worker resolves this already-paid exit; no further slot is permitted.
			e.scheduleExpired = true
			return
		}
		e.scheduleExpired = true
	}
	before := e.domain.holdStats.DroppedPackets
	_ = e.cancelLocked()
	e.domain.holdStats.WatchdogDroppedPackets += e.domain.holdStats.DroppedPackets - before
}

func (e *ReservedEpisode) validLocked() bool {
	if e.self != e || e.closed {
		return false
	}
	_, ok := e.domain.episodes[e]
	return ok
}

// Due returns an absolute slot time; a transition to Gap must not reset this anchor.
func (e *ReservedEpisode) Due() (int, Slot, time.Time, bool) {
	if e == nil || e.domain == nil {
		return 0, Slot{}, time.Time{}, false
	}
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	if !e.validLocked() || e.scheduleExpired || e.next >= len(e.episode.slots) {
		return 0, Slot{}, time.Time{}, false
	}
	s := e.episode.slots[e.next]
	return e.next, s, e.start.Add(s.After), true
}

// Submit retains domain fencing through Bind and consumes a slot even if Bind fails.
func (e *ReservedEpisode) Submit(index int, cost uint64, admit, send func() error) error {
	return e.submit(index, cost, time.Now, admit, send)
}

func (e *ReservedEpisode) submit(index int, cost uint64, clock func() time.Time, admit, send func() error) error {
	if e == nil || e.domain == nil || clock == nil || send == nil {
		return ErrReservation
	}
	d := e.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if !e.validLocked() || e.scheduleExpired || index != e.next || index < 0 || index >= len(e.episode.slots) {
		return ErrReservation
	}
	if e.drainRequested {
		return ErrHoldDeadline
	}
	s := e.episode.slots[index]
	if e.idleReservation != nil && cost != uint64(s.OuterBytes) {
		return ErrBudget
	}
	if e.idleReservation != nil && (d.held != nil || d.exitHeld != nil) {
		_ = e.cancelLocked()
		return ErrSchedule
	}
	if cost > uint64(s.OuterBytes) {
		return ErrBudget
	}
	now, err := d.sampleClockLocked(clock)
	if err != nil {
		return err
	}
	due := e.start.Add(s.After)
	if now.Before(due) {
		return ErrSchedule
	}
	if now.After(due.Add(e.episode.maxHold)) {
		if e.progressiveExitOwner {
			e.scheduleExpired = true
			return ErrHoldDeadline
		}
		_ = e.cancelLocked()
		return ErrSchedule
	}
	if admit != nil {
		if err := admit(); err != nil {
			_ = e.cancelLocked()
			return err
		}
	}
	now, err = d.sampleClockLocked(clock)
	if err != nil {
		return err
	}
	if now.Before(due) || now.After(due.Add(e.episode.maxHold)) || !e.episode.deadline.IsZero() && !now.Before(e.episode.deadline) {
		if e.progressiveExitOwner && !now.Before(due) {
			e.scheduleExpired = true
			return ErrHoldDeadline
		}
		_ = e.cancelLocked()
		return ErrSchedule
	}
	var remainder *PacketHold
	if d.held != nil {
		if d.held.owner == e && now.Before(d.held.until) {
			remainder = d.held
			if err := d.budget.EndHolding(now); err != nil {
				return err
			}
		} else if err := d.held.yieldLocked(now); err != nil {
			return err
		}
	}
	if err := d.budget.Spend(e.reservation, cost, now); err != nil {
		_ = e.cancelLocked()
		return err
	}
	if e.idleReservation != nil {
		if err := e.idleReservation.owner.spend(e.idleReservation, cost, now); err != nil {
			_ = e.cancelLocked()
			return err
		}
	}
	e.next++
	d.slotTiming.record(now.Sub(due))
	err = send()
	if err != nil || e.next == len(e.episode.slots) {
		_ = e.cancelLocked()
	} else if remainder != nil {
		now, err = d.sampleClockLocked(clock)
		if err != nil {
			return err
		}
		if !now.Before(remainder.until) {
			if err := remainder.yieldLocked(now); err != nil {
				return err
			}
			return ErrHoldDeadline
		}
		if err := d.budget.BeginHolding(e.reservation, remainder.until, now); err != nil {
			_ = e.cancelLocked()
			return err
		}
	}
	return err
}

// SubmitExit refuses permission funded by another egress domain.
func (d *SendDomain) SubmitExit(e *ReservedEpisode, cost uint64, admit, send func() error) error {
	if d == nil || e == nil || e.domain != d {
		return ErrReservation
	}
	return e.SubmitExit(cost, admit, send)
}

// SubmitExit spends the prepaid escape allowance once and terminates the remaining schedule.
func (e *ReservedEpisode) SubmitExit(cost uint64, admit, send func() error) error {
	if e == nil || e.domain == nil || send == nil {
		return ErrReservation
	}
	d := e.domain
	d.mu.Lock()
	defer d.mu.Unlock()
	if !e.validLocked() {
		return ErrReservation
	}
	if e.idleReservation != nil {
		return ErrSchedule
	}
	if cost > e.exitLeft {
		return ErrBudget
	}
	if admit != nil {
		if err := admit(); err != nil {
			_ = e.cancelLocked()
			return err
		}
	}
	now, err := d.sampleClockLocked(e.clock)
	if err != nil {
		return err
	}
	if d.held != nil && !now.Before(d.held.until) {
		if err := d.held.yieldLocked(now); err != nil {
			return err
		}
	}
	if err := d.budget.Spend(e.reservation, cost, now); err != nil {
		_ = e.cancelLocked()
		return err
	}
	e.exitLeft = 0
	if d.held != nil {
		if err := d.held.yieldLocked(now); err != nil {
			_ = e.cancelLocked()
			return err
		}
	}
	err = send()
	cleanup := e.cancelLocked()
	if err != nil {
		return err
	}
	return cleanup
}

// Cancel frees only unused permission and joins any in-progress domain submit.
func (e *ReservedEpisode) Cancel() error {
	if e == nil || e.domain == nil || e.self != e {
		return ErrReservation
	}
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	return e.cancelLocked()
}

// cancelForPolicy records an existing policy decision without changing cancellation.
func (e *ReservedEpisode) cancelForPolicy(reason PolicyCancellation) error {
	if e == nil || e.domain == nil || e.self != e {
		return ErrReservation
	}
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	if e.validLocked() && !e.scheduleExpired && !e.drainRequested {
		e.policyCancellation = reason
	}
	return e.cancelLocked()
}

// PolicyCancellation reports a local decision, not evidence of network congestion.
func (e *ReservedEpisode) PolicyCancellation() PolicyCancellation {
	if e == nil || e.domain == nil || e.self != e {
		return NoPolicyCancellation
	}
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	if e.domain.failure != nil {
		return NoPolicyCancellation
	}
	return e.policyCancellation
}

// cancelForReadiness retains the reason without changing cancellation or funded-exit semantics.
func (e *ReservedEpisode) cancelForReadiness() error {
	return e.cancelForReadinessLoss(ReadinessLoss{})
}

func (e *ReservedEpisode) cancelForReadinessLoss(loss ReadinessLoss) error {
	if e == nil || e.domain == nil || e.self != e {
		return ErrReservation
	}
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	if e.validLocked() && !e.scheduleExpired && !e.drainRequested {
		e.readinessCancelled = true
		e.readinessLoss = loss
	}
	return e.cancelLocked()
}

// ReadinessLoss is historical and does not advance clocks or cancel an episode.
func (e *ReservedEpisode) ReadinessLoss() ReadinessLoss {
	if e == nil || e.domain == nil {
		return ReadinessLoss{}
	}
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	if !e.readinessCancelled || e.domain.failure != nil {
		return ReadinessLoss{}
	}
	return e.readinessLoss
}

// ReadinessCancelled distinguishes key/path withdrawal from a live schedule deadline.
func (e *ReservedEpisode) ReadinessCancelled() bool {
	if e == nil || e.domain == nil {
		return false
	}
	e.domain.mu.Lock()
	defer e.domain.mu.Unlock()
	return e.readinessCancelled && e.domain.failure == nil
}

func (e *ReservedEpisode) cancelLocked() error {
	if e.closed {
		return nil
	}
	if !e.validLocked() {
		return ErrReservation
	}
	if h := e.domain.held; h != nil && h.owner == e {
		now, err := e.domain.sampleClockLocked(e.clock)
		if err != nil {
			return err
		}
		if err := h.finishLocked(now, false); err != nil {
			return err
		}
	}
	if h := e.domain.exitHeld; h != nil && h.owner == e {
		h.discardExitLocked()
	}
	if err := e.domain.budget.Release(e.reservation); err != nil {
		return err
	}
	if e.idleReservation != nil {
		e.idleReservation.owner.release(e.idleReservation)
	}
	e.closed = true
	close(e.done)
	if e.timer != nil {
		e.timer.Stop()
	}
	delete(e.domain.episodes, e)
	return nil
}
