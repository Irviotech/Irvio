// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"sync"
	"time"
)

type ActivityEvent uint8

const (
	UsefulTx ActivityEvent = iota
	UsefulRx
	DummyTx
	DummyRx
	ControlTx
	ControlRx
	ExtensionTx
	ExtensionRx
	PathConfirmed
	PathUnconfirmed
	KeyReady
	KeyUnavailable
	CongestionOn
	CongestionOff
)

type ModePolicy struct {
	ActivityWindow time.Duration
	BulkQueueBytes uint64
	AllowIdle      bool
}

type ModeState struct {
	Mode          Mode
	Revision      uint64
	CanStart      bool
	EpisodeActive bool
}

// ModeController owns local policy only; observations must follow authenticated data validation.
type ModeController struct {
	mu                             sync.Mutex
	policy                         ModePolicy
	lastNow, usefulUntil           time.Time
	queued                         uint64
	pathReady, keyReady, congested bool
	revision                       uint64
	active                         *ReservedEpisode
	clock                          func() (time.Time, error)
	failure                        error
}

func NewModeController(policy ModePolicy) (*ModeController, error) {
	if policy.ActivityWindow <= 0 || policy.ActivityWindow > time.Second || policy.BulkQueueBytes == 0 || policy.BulkQueueBytes > 4*1024*1024 {
		return nil, ErrSchedule
	}
	return &ModeController{policy: policy}, nil
}

func newModeControllerClock(policy ModePolicy, clock func() (time.Time, error)) (*ModeController, error) {
	if clock == nil {
		return nil, ErrSchedule
	}
	c, err := NewModeController(policy)
	if err != nil {
		return nil, err
	}
	c.clock = clock
	return c, nil
}

// sampleClockLocked never acquires a domain lock; admission may already hold that lock.
func (c *ModeController) sampleClockLocked(fallback func() time.Time) (time.Time, error) {
	if c.failure != nil {
		return time.Time{}, c.failure
	}
	if c.clock == nil {
		return fallback(), nil
	}
	now, err := c.clock()
	if err == nil && now.Before(c.lastNow) {
		err = ErrBudgetTime
	}
	if err != nil {
		c.failure = err
		c.pathReady, c.keyReady = false, false
		c.revision++
		return time.Time{}, err
	}
	return now, nil
}

func (c *ModeController) advanceLocked(now time.Time) error {
	if now.Before(c.lastNow) {
		return ErrSchedule
	}
	c.lastNow = now
	if c.active != nil {
		select {
		case <-c.active.done:
			c.active = nil
		default:
		}
	}
	return nil
}

// Observe never turns authenticated non-data into application activity.
func (c *ModeController) Observe(event ActivityEvent, now time.Time) error {
	return c.observe(event, func() time.Time { return now })
}

// ObserveNow samples local monotonic time after serialization of concurrent Device events.
func (c *ModeController) ObserveNow(event ActivityEvent) error {
	return c.observe(event, time.Now)
}

func (c *ModeController) observe(event ActivityEvent, clock func() time.Time) error {
	if event > CongestionOff {
		return ErrSchedule
	}
	c.mu.Lock()
	now, err := c.sampleClockLocked(clock)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	if err := c.advanceLocked(now); err != nil {
		c.mu.Unlock()
		return err
	}
	changed := true
	switch event {
	case UsefulTx, UsefulRx:
		c.usefulUntil = now.Add(c.policy.ActivityWindow)
	case PathConfirmed:
		c.pathReady = true
	case PathUnconfirmed:
		c.pathReady = false
	case KeyReady:
		c.keyReady = true
	case KeyUnavailable:
		c.keyReady = false
	case CongestionOn:
		c.congested = true
	case CongestionOff:
		c.congested = false
	default:
		changed = false
	}
	if changed {
		c.revision++
	}
	var cancel *ReservedEpisode
	lostReadiness := !c.pathReady || !c.keyReady
	loss := ReadinessLoss{KeyUnavailable: !c.keyReady, PathUnconfirmed: !c.pathReady}
	policyReason := IdlePreemptionCancellation
	if c.congested {
		policyReason = CongestionCancellation
	}
	if !c.pathReady || !c.keyReady || c.congested || c.active != nil && c.active.episode.mode == Idle && (event == UsefulTx || event == UsefulRx) {
		cancel = c.active
		c.active = nil
	}
	c.mu.Unlock()
	if cancel != nil {
		if lostReadiness {
			return cancel.cancelForReadinessLoss(loss)
		}
		return cancel.cancelForPolicy(policyReason)
	}
	return nil
}

// SetQueue is a current ready-byte observation, not an implicit UsefulTx event.
func (c *ModeController) SetQueue(bytes uint64, now time.Time) error {
	return c.setQueue(bytes, func() time.Time { return now })
}

func (c *ModeController) SetQueueNow(bytes uint64) error {
	return c.setQueue(bytes, time.Now)
}

func (c *ModeController) setQueue(bytes uint64, clock func() time.Time) error {
	c.mu.Lock()
	now, err := c.sampleClockLocked(clock)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	if err := c.advanceLocked(now); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.queued != bytes {
		c.queued = bytes
		c.revision++
	}
	var cancel *ReservedEpisode
	if bytes > 0 && c.active != nil && c.active.episode.mode == Idle {
		cancel, c.active = c.active, nil
	}
	c.mu.Unlock()
	if cancel != nil {
		return cancel.cancelForPolicy(IdlePreemptionCancellation)
	}
	return nil
}

func (c *ModeController) stateLocked(now time.Time) ModeState {
	mode := Idle
	if c.queued >= c.policy.BulkQueueBytes {
		mode = Bulk
	} else if c.queued > 0 {
		mode = Active
	} else if c.active != nil && c.active.episode.mode == Active {
		mode = Gap
	} else if c.active != nil && c.active.episode.mode == Bulk {
		mode = Bulk
	} else if now.Before(c.usefulUntil) {
		mode = Active
	}
	return ModeState{Mode: mode, Revision: c.revision, EpisodeActive: c.active != nil, CanStart: c.active == nil && c.pathReady && c.keyReady && !c.congested && (mode == Active || mode == Bulk || mode == Idle && c.policy.AllowIdle)}
}

func (c *ModeController) State(now time.Time) (ModeState, error) {
	return c.state(func() time.Time { return now })
}

func (c *ModeController) StateNow() (ModeState, error) {
	return c.state(time.Now)
}

func (c *ModeController) state(clock func() time.Time) (ModeState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now, err := c.sampleClockLocked(clock)
	if err != nil {
		return ModeState{}, err
	}
	if err := c.advanceLocked(now); err != nil {
		return ModeState{}, err
	}
	return c.stateLocked(now), nil
}

// Attach commits a funded proposal only if observations still match its selection revision.
func (c *ModeController) Attach(grant *ReservedEpisode, revision uint64, now time.Time) error {
	return c.attach(grant, revision, func() time.Time { return now })
}

func (c *ModeController) AttachNow(grant *ReservedEpisode, revision uint64) error {
	return c.attach(grant, revision, time.Now)
}

func (c *ModeController) attach(grant *ReservedEpisode, revision uint64, clock func() time.Time) error {
	if grant == nil || grant.self != grant {
		return ErrReservation
	}
	c.mu.Lock()
	now, err := c.sampleClockLocked(clock)
	if err != nil {
		c.mu.Unlock()
		_ = grant.Cancel()
		return err
	}
	if c.active == grant {
		c.mu.Unlock()
		return ErrReservation
	}
	err = c.advanceLocked(now)
	state := c.stateLocked(now)
	if err == nil && state.CanStart && revision == c.revision && grant.episode.mode == state.Mode {
		select {
		case <-grant.done:
			err = ErrReservation
		default:
			c.active = grant
		}
	} else if err == nil {
		err = ErrSchedule
	}
	c.mu.Unlock()
	if err != nil {
		_ = grant.Cancel()
	}
	return err
}

// ReconcileReadiness requires the caller to fence the authoritative key and path until admission.
func (c *ModeController) ReconcileReadiness(keyReady, pathReady bool) error {
	c.mu.Lock()
	now, err := c.sampleClockLocked(time.Now)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	if err := c.advanceLocked(now); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.keyReady != keyReady || c.pathReady != pathReady {
		c.keyReady, c.pathReady = keyReady, pathReady
		c.revision++
	}
	var cancel *ReservedEpisode
	if !keyReady || !pathReady {
		cancel, c.active = c.active, nil
	}
	c.mu.Unlock()
	if cancel != nil {
		return cancel.cancelForReadinessLoss(ReadinessLoss{KeyUnavailable: !keyReady, PathUnconfirmed: !pathReady})
	}
	return nil
}
