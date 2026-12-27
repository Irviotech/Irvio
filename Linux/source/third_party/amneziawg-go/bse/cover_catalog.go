// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

type CoverSchedule struct {
	ID      uint16
	Profile ScheduleProfile
}
type coverSchedules struct{ entries []CoverSchedule }

// WithSchedules copies trusted local profiles; incoming packets cannot create or alter entries.
func (p CoverPolicy) WithSchedules(entries []CoverSchedule) (CoverPolicy, error) {
	if p.schedules != nil || len(entries) == 0 || len(entries) > 64 {
		return CoverPolicy{}, ErrSchedule
	}
	owned := append([]CoverSchedule(nil), entries...)
	seen := make(map[uint16]bool, len(owned))
	for _, entry := range owned {
		found := false
		for i := 0; i < len(p.aliases); i += 4 {
			if uint16(p.aliases[i])<<8|uint16(p.aliases[i+1]) == entry.ID {
				found = true
				break
			}
		}
		if !found || entry.ID == 0 || seen[entry.ID] {
			return CoverPolicy{}, ErrSchedule
		}
		seen[entry.ID] = true
		for _, mode := range []Mode{Active, Bulk} {
			if err := ValidateScheduleMode(entry.Profile, mode, 1, 65535); err != nil {
				return CoverPolicy{}, err
			}
		}
		if entry.Profile.Idle != (ModeProfile{}) || entry.Profile.IdleBytesPerSecond != 0 {
			if err := ValidateScheduleMode(entry.Profile, Idle, 1, 65535); err != nil {
				return CoverPolicy{}, err
			}
		}
	}
	p.schedules = &coverSchedules{owned}
	return p, nil
}

func (p CoverPolicy) HasSchedules() bool { return p.schedules != nil }

// ValidateSchedules binds all aliases to the Device's fixed path and shared Idle quota.
func (p CoverPolicy) ValidateSchedules(local Capabilities, minOuter, maxOuter uint32, idleRate uint64) error {
	if p.schedules == nil {
		return nil
	}
	for _, entry := range p.schedules.entries {
		if p.limit(local, entry.ID) == 0 {
			return ErrCaps
		}
		for _, mode := range []Mode{Active, Bulk} {
			if err := ValidateScheduleMode(entry.Profile, mode, minOuter, maxOuter); err != nil {
				return err
			}
		}
		if entry.Profile.Idle != (ModeProfile{}) || entry.Profile.IdleBytesPerSecond != 0 {
			if idleRate == 0 || entry.Profile.IdleBytesPerSecond != idleRate {
				return ErrSchedule
			}
			if err := ValidateScheduleMode(entry.Profile, Idle, minOuter, maxOuter); err != nil {
				return err
			}
		}
	}
	return nil
}

// SampleCoverEpisode selects a trusted alias without consuming the hint before admission.
func (k *KeyCapabilities) SampleCoverEpisode(fallback ScheduleProfile, mode Mode, minOuter, maxOuter uint32, now time.Time) (Episode, error) {
	return k.sampleCoverEpisode(fallback, mode, minOuter, maxOuter, func() time.Time { return now })
}

func (k *KeyCapabilities) SampleCoverEpisodeNow(fallback ScheduleProfile, mode Mode, minOuter, maxOuter uint32) (Episode, error) {
	return k.sampleCoverEpisode(fallback, mode, minOuter, maxOuter, time.Now)
}

func (k *KeyCapabilities) sampleCoverEpisode(fallback ScheduleProfile, mode Mode, minOuter, maxOuter uint32, clock func() time.Time) (Episode, error) {
	k.mu.Lock()
	now, err := k.sampleHintClockLocked(clock)
	if err != nil {
		k.mu.Unlock()
		return Episode{}, err
	}
	if k.retired || !k.current || !k.confirmed || now.Before(k.hints.lastNow) {
		k.mu.Unlock()
		return Episode{}, ErrSchedule
	}
	k.hints.lastNow = now
	hint, policy := k.hints.pending, k.hints.policy
	k.mu.Unlock()
	selected := false
	if now.Before(hint.ExpiresAt) {
		if hint.ProfileID == 0 {
			selected = true
		} else if policy.schedules != nil {
			for _, entry := range policy.schedules.entries {
				if entry.ID == hint.ProfileID {
					fallback = entry.Profile
					selected = true
					break
				}
			}
		}
	}
	e, err := SampleEpisode(fallback, mode, minOuter, maxOuter)
	if err != nil {
		return Episode{}, err
	}
	if selected {
		e, err = e.WithDeadline(hint.ExpiresAt)
		e.hint = hint
	}
	return e, err
}
