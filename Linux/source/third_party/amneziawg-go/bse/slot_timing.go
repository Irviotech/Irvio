// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

// SlotAdmissionTiming measures final admission against due time, not NIC emission.
type SlotAdmissionTiming struct {
	Samples, MaxNanoseconds uint64
	// Disjoint buckets: zero, (0,100us], (100,250us], (250,500us], (500us,1ms], >1ms.
	LatenessBuckets [6]uint64
	Overflow        bool
}

func (s *SlotAdmissionTiming) record(delay time.Duration) {
	if delay < 0 {
		return
	}
	ns := uint64(delay)
	if ns > s.MaxNanoseconds {
		s.MaxNanoseconds = ns
	}
	index := 0
	for _, bound := range [...]time.Duration{0, 100 * time.Microsecond, 250 * time.Microsecond, 500 * time.Microsecond, time.Millisecond} {
		if delay <= bound {
			break
		}
		index++
	}
	for _, value := range []*uint64{&s.Samples, &s.LatenessBuckets[index]} {
		if *value == ^uint64(0) {
			s.Overflow = true
		} else {
			*value++
		}
	}
}

// SlotTiming reads cumulative admission observations without advancing any clock.
func (d *SendDomain) SlotTiming() SlotAdmissionTiming {
	if d == nil {
		return SlotAdmissionTiming{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.slotTiming
}
