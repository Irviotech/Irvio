// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"time"
)

var ErrSchedule = errors.New("invalid or unavailable BSE schedule")

type Mode uint8

const (
	Idle Mode = iota
	Active
	Gap
	Bulk
	maxEpisodeSlots = 64
	maxEpisodeTime  = time.Second
)

// ModeProfile is local policy, never executable peer-supplied configuration.
type ModeProfile struct {
	MinSlots, MaxSlots           int
	MinInterval, MaxInterval     time.Duration
	MinOuterBytes, MaxOuterBytes uint32
}

type ScheduleProfile struct {
	Idle, Active, Bulk ModeProfile
	MaxHold            time.Duration
	IdleBytesPerSecond uint64
}

type Slot struct {
	After      time.Duration
	OuterBytes uint32
}

// Episode is a proposal; it grants neither transmission nor holding permission.
type Episode struct {
	mode     Mode
	maxHold  time.Duration
	idleRate uint64
	slots    []Slot
	deadline time.Time
	hint     CoverHint
}

func (e Episode) SelectedHint() (CoverHint, bool) { return e.hint, !e.hint.ExpiresAt.IsZero() }

// WithDeadline can only tighten a proposal; it cannot modify an already funded episode.
func (e Episode) WithDeadline(deadline time.Time) (Episode, error) {
	if deadline.IsZero() {
		return Episode{}, ErrSchedule
	}
	if e.deadline.IsZero() || deadline.Before(e.deadline) {
		e.deadline = deadline
	}
	return e, nil
}

func (e Episode) Mode() Mode             { return e.mode }
func (e Episode) MaxHold() time.Duration { return e.maxHold }
func (e Episode) IdleRate() uint64       { return e.idleRate }
func (e Episode) Slots() []Slot          { return append([]Slot(nil), e.slots...) }

// SampleEpisode uses OS CSPRNG state independently of Noise keys and transport nonces.
func SampleEpisode(profile ScheduleProfile, mode Mode, minOuter, maxOuter uint32) (Episode, error) {
	return sampleEpisode(profile, mode, minOuter, maxOuter, rand.Reader)
}

func sampleEpisode(profile ScheduleProfile, mode Mode, minOuter, maxOuter uint32, random io.Reader) (Episode, error) {
	if random == nil {
		return Episode{}, ErrSchedule
	}
	profile, p, err := scheduleParameters(profile, mode, minOuter, maxOuter)
	if err != nil {
		return Episode{}, err
	}
	n, err := scheduleUniform(random, uint64(p.MaxSlots-p.MinSlots+1))
	if err != nil {
		return Episode{}, err
	}
	e := Episode{mode: mode, maxHold: profile.MaxHold}
	if mode == Idle {
		e.idleRate = profile.IdleBytesPerSecond
	}
	var after time.Duration
	for i := 0; i < p.MinSlots+int(n); i++ {
		delta, err := scheduleUniform(random, uint64(p.MaxInterval-p.MinInterval)+1)
		if err != nil {
			return Episode{}, err
		}
		length, err := scheduleUniform(random, uint64(p.MaxOuterBytes-p.MinOuterBytes)+1)
		if err != nil {
			return Episode{}, err
		}
		after += p.MinInterval + time.Duration(delta)
		e.slots = append(e.slots, Slot{after, p.MinOuterBytes + uint32(length)})
	}
	return e, nil
}

// ValidateScheduleMode checks local configuration without consuming randomness.
func ValidateScheduleMode(profile ScheduleProfile, mode Mode, minOuter, maxOuter uint32) error {
	_, _, err := scheduleParameters(profile, mode, minOuter, maxOuter)
	return err
}

func scheduleParameters(profile ScheduleProfile, mode Mode, minOuter, maxOuter uint32) (ScheduleProfile, ModeProfile, error) {
	if minOuter == 0 || minOuter > maxOuter || maxOuter > 65535 {
		return profile, ModeProfile{}, ErrSchedule
	}
	if profile.MaxHold == 0 {
		profile.MaxHold = time.Millisecond
	}
	if profile.MaxHold != time.Millisecond && profile.MaxHold != 4*time.Millisecond && profile.MaxHold != 8*time.Millisecond {
		return profile, ModeProfile{}, ErrSchedule
	}
	var p ModeProfile
	switch mode {
	case Idle:
		if profile.IdleBytesPerSecond == 0 || profile.IdleBytesPerSecond > maxCapacity {
			return profile, ModeProfile{}, ErrSchedule
		}
		p = profile.Idle
	case Active:
		p = profile.Active
	case Bulk:
		p = profile.Bulk
	default:
		return profile, p, ErrSchedule
	}
	if p.MinSlots < 1 || p.MinSlots > p.MaxSlots || p.MaxSlots > maxEpisodeSlots || p.MinInterval < 0 || p.MinInterval > p.MaxInterval || p.MaxInterval > maxEpisodeTime/time.Duration(p.MaxSlots) || p.MinOuterBytes < minOuter || p.MinOuterBytes > p.MaxOuterBytes || p.MaxOuterBytes > maxOuter {
		return profile, p, ErrSchedule
	}
	return profile, p, nil
}

// Gap continues an admitted episode; it cannot sample a new tail or move its slots.
func (e Episode) AsGap() (Episode, error) {
	if e.mode != Active && e.mode != Gap || len(e.slots) == 0 {
		return Episode{}, ErrSchedule
	}
	e.mode = Gap
	return e, nil
}

// ReservationCost covers all-dummy sends plus explicit union holding and exit allowance.
func (e Episode) ReservationCost(capacity uint64, holding time.Duration, exitBytes uint64) (uint64, error) {
	if len(e.slots) == 0 || capacity == 0 || capacity > maxCapacity || holding < 0 || holding > e.slots[len(e.slots)-1].After {
		return 0, ErrSchedule
	}
	hi, lo := bits.Mul64(uint64(holding), capacity)
	q, r := bits.Div64(hi, lo, uint64(time.Second))
	if r != 0 {
		q++
	}
	total, carry := bits.Add64(q, exitBytes, 0)
	if carry != 0 {
		return 0, ErrSchedule
	}
	for _, s := range e.slots {
		total, carry = bits.Add64(total, uint64(s.OuterBytes), 0)
		if carry != 0 {
			return 0, ErrSchedule
		}
	}
	return total, nil
}

// Rejection sampling avoids modulo bias and fails closed on a broken random source.
func scheduleUniform(random io.Reader, n uint64) (uint64, error) {
	if n == 0 {
		return 0, ErrSchedule
	}
	if n == 1 {
		return 0, nil
	}
	threshold := -n % n
	var buf [8]byte
	for i := 0; i < 16; i++ {
		if _, err := io.ReadFull(random, buf[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint64(buf[:])
		if v >= threshold {
			return v % n, nil
		}
	}
	return 0, ErrSchedule
}
