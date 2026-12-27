// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"encoding/binary"
	"sort"
	"time"
)

type CoverProfileLimit struct{ ID, MaxDurationMS uint16 }

// CoverPolicy owns trusted alias limits; it contains neither peer-supplied code nor mutable slices.
type CoverPolicy struct {
	catalog      Catalog
	defaultLimit uint16
	aliases      string
	minInterval  time.Duration
	schedules    *coverSchedules
}

func NewCoverPolicy(catalog Catalog, defaultLimit uint16, aliases []CoverProfileLimit, minInterval time.Duration) (CoverPolicy, error) {
	if defaultLimit == 0 || defaultLimit > 1000 || len(aliases) > 64 || minInterval <= 0 || minInterval > time.Second {
		return CoverPolicy{}, ErrSchedule
	}
	if len(aliases) > 0 && (catalog.ID == [16]byte{} || catalog.Revision == 0 || catalog.MaxDurationMS == 0 || catalog.MaxDurationMS > 1000) {
		return CoverPolicy{}, ErrCaps
	}
	owned := append([]CoverProfileLimit(nil), aliases...)
	sort.Slice(owned, func(i, j int) bool { return owned[i].ID < owned[j].ID })
	wire := make([]byte, 4*len(owned))
	for i, alias := range owned {
		if alias.ID == 0 || alias.MaxDurationMS == 0 || alias.MaxDurationMS > 1000 || i > 0 && owned[i-1].ID == alias.ID {
			return CoverPolicy{}, ErrSchedule
		}
		binary.BigEndian.PutUint16(wire[4*i:], alias.ID)
		binary.BigEndian.PutUint16(wire[4*i+2:], alias.MaxDurationMS)
	}
	return CoverPolicy{catalog: catalog, defaultLimit: defaultLimit, aliases: string(wire), minInterval: minInterval}, nil
}

func (p CoverPolicy) limit(local Capabilities, id uint16) uint16 {
	if id == 0 {
		return p.defaultLimit
	}
	cat, ok := local.Catalog()
	if !ok || cat.ID != p.catalog.ID || cat.Revision != p.catalog.Revision {
		return 0
	}
	for i := 0; i < len(p.aliases); i += 4 {
		if uint16(p.aliases[i])<<8|uint16(p.aliases[i+1]) == id {
			limit := uint16(p.aliases[i+2])<<8 | uint16(p.aliases[i+3])
			return min(limit, cat.MaxDurationMS, p.catalog.MaxDurationMS)
		}
	}
	return 0
}

type CoverHint struct {
	ProfileID uint16
	ExpiresAt time.Time
	counter   uint64
}

type coverHintState struct {
	policy                CoverPolicy
	seen                  bool
	counter               uint64
	lastNow, lastAccepted time.Time
	pending               CoverHint
}

// AcceptHint must follow complete container validation, AEAD and replay acceptance.
func (k *KeyCapabilities) AcceptHint(body []byte, counter uint64, now time.Time) bool {
	return k.AcceptHintStatus(body, counter, now) == ""
}

// AcceptHintStatus reports local rejection without changing hint admission or replay state.
func (k *KeyCapabilities) AcceptHintStatus(body []byte, counter uint64, now time.Time) string {
	if len(body) != 8 || body[0] != 1 || body[1] != 0 || body[6] != 0 || body[7] != 0 {
		return "CONTROL_INVALID"
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	now, err := k.sampleHintClockLocked(func() time.Time { return now })
	if err != nil {
		return "CLOCK_UNAVAILABLE"
	}
	h := &k.hints
	if k.retired || !k.current || !k.confirmed || now.Before(h.lastNow) || h.seen && counter <= h.counter {
		return "KEY_OR_COUNTER_STALE"
	}
	h.lastNow, h.counter, h.seen = now, counter, true
	id, duration := binary.BigEndian.Uint16(body[2:4]), binary.BigEndian.Uint16(body[4:6])
	limit := h.policy.limit(k.local, id)
	if limit == 0 {
		return "FEATURE_LOCAL_DENIED"
	}
	if duration == 0 || duration > limit {
		return "FEATURE_PARAMS_UNUSABLE"
	}
	if !h.lastAccepted.IsZero() && now.Sub(h.lastAccepted) < h.policy.minInterval {
		return "CONTROL_RATE_LIMITED"
	}
	h.lastAccepted = now
	h.pending = CoverHint{ProfileID: id, ExpiresAt: now.Add(time.Duration(duration) * time.Millisecond), counter: counter}
	return ""
}

// TakeHint consumes once; callers must recheck the deadline when admitting the next episode.
func (k *KeyCapabilities) TakeHint(now time.Time) (CoverHint, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now, err := k.sampleHintClockLocked(func() time.Time { return now })
	if err != nil {
		return CoverHint{}, false
	}
	h := &k.hints
	if now.Before(h.lastNow) {
		return CoverHint{}, false
	}
	h.lastNow = now
	result := h.pending
	h.pending = CoverHint{}
	return result, !k.retired && k.current && k.confirmed && now.Before(result.ExpiresAt)
}

// PeekHint leaves a candidate pending until a matching episode is actually admitted.
func (k *KeyCapabilities) PeekHint(now time.Time) (CoverHint, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now, err := k.sampleHintClockLocked(func() time.Time { return now })
	if err != nil {
		return CoverHint{}, false
	}
	h := &k.hints
	if now.Before(h.lastNow) {
		return CoverHint{}, false
	}
	h.lastNow = now
	return h.pending, !k.retired && k.current && k.confirmed && now.Before(h.pending.ExpiresAt)
}

// ConsumeHint cannot remove a newer hint that arrived during admission.
func (k *KeyCapabilities) ConsumeHint(expected CoverHint) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.clockFailure != nil || k.retired || !k.current || !k.confirmed || expected.ExpiresAt.IsZero() || k.hints.pending != expected {
		return false
	}
	k.hints.pending = CoverHint{}
	return true
}
