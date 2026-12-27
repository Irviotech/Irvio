// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"testing"
	"time"
)

func TestQueueAgePerItemAndUnknown(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, now)
	h := &PacketHold{owner: &ReservedEpisode{domain: d}, enqueued: []time.Time{now, now.Add(time.Millisecond)}}
	h.observeQueueAgeLocked(now.Add(2*time.Millisecond), 1)
	h.observeQueueAgeLocked(now.Add(3*time.Millisecond), 1)
	if s := d.HoldingStats(); s.QueueAgeSamples != 2 || s.QueueAgeNanoseconds != uint64(4*time.Millisecond) || s.QueueAgeMaxNanoseconds != uint64(2*time.Millisecond) || len(h.enqueued) != 0 {
		t.Fatal(s)
	}
	h.enqueued = []time.Time{now}
	h.observeQueueAgeLocked(time.Time{}, 1)
	if d.HoldingStats().QueueAgeUnavailable != 1 || len(h.enqueued) != 0 {
		t.Fatal("faulted clock measurement invented")
	}
	d.holdStats.QueueAgeNanoseconds = ^uint64(0)
	h.enqueued = []time.Time{now}
	h.observeQueueAgeLocked(now.Add(time.Nanosecond), 1)
	if s := d.HoldingStats(); !s.QueueAgeOverflow || s.QueueAgeNanoseconds != ^uint64(0) {
		t.Fatal(s)
	}
}
