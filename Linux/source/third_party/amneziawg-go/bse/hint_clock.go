// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

func newKeyCapabilitiesClock(local, required Capabilities, policy CoverPolicy, clock func() (time.Time, error)) (*KeyCapabilities, error) {
	if clock == nil {
		return nil, ErrSchedule
	}
	k, err := NewKeyCapabilitiesWithCover(local, required, policy)
	if err != nil {
		return nil, err
	}
	k.clock = clock
	return k, nil
}

// sampleHintClockLocked uses the common source directly, without acquiring a send-domain lock.
func (k *KeyCapabilities) sampleHintClockLocked(fallback func() time.Time) (time.Time, error) {
	if k.clockFailure != nil {
		return time.Time{}, k.clockFailure
	}
	if k.clock == nil {
		return fallback(), nil
	}
	now, err := k.clock()
	if err == nil && now.Before(k.clockLast) {
		err = ErrBudgetTime
	}
	if err != nil {
		k.clockFailure = err
		k.hints.pending = CoverHint{}
		return time.Time{}, err
	}
	k.clockLast = now
	return now, nil
}
