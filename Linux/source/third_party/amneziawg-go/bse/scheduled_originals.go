// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "sync/atomic"

type scheduledOriginals struct {
	parts    atomic.Uint32
	expected uint32
	count    uint64
}

// ObserveScheduledSubmission counts an original once only after every part succeeds in scheduled Bind.
func (d Datagram) ObserveScheduledSubmission() uint64 {
	s := d.scheduled
	if s == nil {
		return 0
	}
	for {
		old := s.parts.Load()
		if old == s.expected || old&d.scheduledPart != 0 {
			return 0
		}
		next := old | d.scheduledPart
		if s.parts.CompareAndSwap(old, next) {
			if next == s.expected {
				return s.count
			}
			return 0
		}
	}
}
