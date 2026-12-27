// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "time"

// observeQueueAgeLocked measures funded-queue residence until transfer, drop or exit handoff.
func (h *PacketHold) observeQueueAgeLocked(now time.Time, count int) {
	s := &h.owner.domain.holdStats
	add := func(p *uint64, n uint64) {
		if n > ^uint64(0)-*p {
			*p = ^uint64(0)
			s.QueueAgeOverflow = true
		} else {
			*p += n
		}
	}
	for i := 0; i < count; i++ {
		if i >= len(h.enqueued) || now.IsZero() || now.Before(h.enqueued[i]) {
			add(&s.QueueAgeUnavailable, 1)
			continue
		}
		age := uint64(now.Sub(h.enqueued[i]))
		add(&s.QueueAgeSamples, 1)
		add(&s.QueueAgeNanoseconds, age)
		s.QueueAgeMaxNanoseconds = max(s.QueueAgeMaxNanoseconds, age)
	}
	n := min(count, len(h.enqueued))
	clear(h.enqueued[:n])
	h.enqueued = h.enqueued[n:]
	if len(h.enqueued) == 0 {
		h.enqueued = nil
	}
}
