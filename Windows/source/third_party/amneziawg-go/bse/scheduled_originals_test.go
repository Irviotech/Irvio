// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestScheduledOriginalPacketCompletion(t *testing.T) {
	p, err := NewPacketizer(1, 1, 500, 1500, 12, false)
	if err != nil {
		t.Fatal(err)
	}
	aggregated, err := p.Plan(1, 1, [][]byte{sizedIP(100), sizedIP(100)})
	if err != nil || len(aggregated) != 1 {
		t.Fatal(err)
	}
	padded, err := p.PadTo(aggregated[0], 500)
	if err != nil {
		t.Fatal(err)
	}
	if padded.ObserveScheduledSubmission() != 2 || aggregated[0].ObserveScheduledSubmission() != 0 {
		t.Fatal("aggregation or padding double-count")
	}
	for _, reverse := range []bool{false, true} {
		frames, err := p.Plan(1, 1, [][]byte{sizedIP(700)})
		if err != nil || len(frames) != 2 {
			t.Fatal(err)
		}
		first, second := 0, 1
		if reverse {
			first, second = second, first
		}
		if frames[first].ObserveScheduledSubmission() != 0 || frames[first].ObserveScheduledSubmission() != 0 {
			t.Fatal("partial or duplicate counted")
		}
		if frames[second].ObserveScheduledSubmission() != 1 {
			t.Fatal("complete split not counted")
		}
	}
	frames, _ := p.Plan(1, 1, [][]byte{sizedIP(700)})
	var count atomic.Uint64
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); count.Add(frames[i%2].ObserveScheduledSubmission()) }(i)
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal("concurrent completion double-count", count.Load())
	}
	dummy, _ := p.Dummy()
	if dummy.ObserveScheduledSubmission() != 0 {
		t.Fatal("dummy counted as useful")
	}
}
