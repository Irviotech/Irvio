// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSendDomainInitialAndFailure(t *testing.T) {
	start := time.Unix(100, 0)
	d, err := NewSendDomain(1000, start)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	send := func() error { called = true; return nil }
	if d.transmit(1, func() time.Time { return start }, send) == nil || called {
		t.Fatal("initial tokens minted")
	}
	now := start.Add(300 * time.Millisecond)
	failure := errors.New("partial send")
	if err := d.transmit(20, func() time.Time { return now }, func() error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	s, err := d.State(now)
	if err != nil || s.TokenHundredths != 1000 || s.ReservedHundredths != 0 {
		t.Fatal("failed submit refunded", s, err)
	}
	if err := d.transmit(11, func() time.Time { return now }, send); err == nil || called {
		t.Fatal("overspend")
	}
}

func TestSendDomainSharedConcurrent(t *testing.T) {
	start := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, start)
	now := start.Add(time.Second)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.transmit(1, func() time.Time { return now }, func() error { accepted.Add(1); return nil })
		}()
	}
	wg.Wait()
	if accepted.Load() != 30 {
		t.Fatal("shared domain limit", accepted.Load())
	}
}

func TestSendDomainCapacityFencedBySubmit(t *testing.T) {
	start := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, start)
	now := start.Add(time.Second)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		d.transmit(10, func() time.Time { return now }, func() error { close(entered); <-release; return nil })
	}()
	<-entered
	changed := make(chan error, 1)
	go func() { changed <- d.Reconfigure(100, now) }()
	select {
	case <-changed:
		t.Fatal("capacity changed inside final submit")
	default:
	}
	close(release)
	<-done
	if err := <-changed; err != nil {
		t.Fatal(err)
	}
	s, err := d.State(now)
	if err != nil || s.Epoch != 2 || s.TokenHundredths != 300 {
		t.Fatal("capacity clamp", s, err)
	}
}
