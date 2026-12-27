// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"sync"
	"testing"
	"time"
)

func TestBSEOrdinaryPendingFencesScheduler(t *testing.T) {
	p := &Peer{}
	p.bseScheduler.profile = bse.ScheduleProfile{MaxHold: time.Millisecond}
	c := &QueueOutboundElementsContainer{}
	c.trackBSEOrdinary(&p.bseScheduler)
	c.trackBSEOrdinary(&p.bseScheduler)
	if p.bseScheduler.ordinaryPending.Load() != 1 {
		t.Fatal("duplicate tracking")
	}
	var reason string
	if p.tryBSEScheduleObserved(nil, [][]byte{{1}}, func(s string) { reason = s }) || reason != "ordinary-send-pending" {
		t.Fatal(reason)
	}
	c.releaseBSEOrdinary()
	c.releaseBSEOrdinary()
	if p.bseScheduler.ordinaryPending.Load() != 0 || c.bseQueuedFor != nil {
		t.Fatal("completion leaked fence")
	}
	p.tryBSEScheduleObserved(nil, [][]byte{{1}}, func(s string) { reason = s })
	if reason == "ordinary-send-pending" {
		t.Fatal("completed send still fenced")
	}
}

func TestBSEOrdinaryPendingConcurrentContainers(t *testing.T) {
	var s bseAutoScheduler
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &QueueOutboundElementsContainer{}
			c.trackBSEOrdinary(&s)
			c.releaseBSEOrdinary()
		}()
	}
	wg.Wait()
	if s.ordinaryPending.Load() != 0 {
		t.Fatal("pending leak")
	}
}

func TestBSEOrdinaryPendingPoolRelease(t *testing.T) {
	d := &Device{}
	d.pool.outboundElementsContainer = NewWaitPool(0, func() any { return &QueueOutboundElementsContainer{elems: make([]*QueueOutboundElement, 0, 1)} })
	var s bseAutoScheduler
	for i := 0; i < 100; i++ {
		c := d.GetOutboundElementsContainer()
		if c.bseQueuedFor != nil || c.bseRun != nil {
			t.Fatal("pooled stale owner")
		}
		c.trackBSEOrdinary(&s)
		c.bseRun = func() { t.Fatal("pool must not execute a task") }
		d.PutOutboundElementsContainer(c)
		if s.ordinaryPending.Load() != 0 {
			t.Fatal("pool cleanup retained fence")
		}
	}
}

func TestBSEQueuedTasksFinishAfterPeerStops(t *testing.T) {
	d := &Device{log: NewLogger(LogLevelSilent, "BSE-queue")}
	d.pool.outboundElementsContainer = NewWaitPool(0, func() any {
		return &QueueOutboundElementsContainer{elems: make([]*QueueOutboundElement, 0, 1)}
	})
	p := &Peer{device: d}
	p.queue.outbound = &autodrainingOutboundQueue{c: make(chan *QueueOutboundElementsContainer, 3)}
	var order []int
	for i := 0; i < 2; i++ {
		index := i
		c := d.GetOutboundElementsContainer()
		c.bseRun = func() { order = append(order, index) }
		p.queue.outbound.c <- c
	}
	p.queue.outbound.c <- nil
	p.stopping.Add(1)
	finished := make(chan struct{})
	go func() { p.RoutineSequentialSender(1); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("stopped peer abandoned queued completion")
	}
	p.stopping.Wait()
	if len(order) != 2 || order[0] != 0 || order[1] != 1 {
		t.Fatal("queued task completion order", order)
	}
	if len(p.queue.outbound.c) != 0 {
		t.Fatal("sender left queued work")
	}
}
