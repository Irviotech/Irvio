// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package reachability

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRenewalTransportFailureKeepsOriginalProof(t *testing.T) {
	c, _, request := controllerFixture(t)
	if err := c.Enable(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	before := c.Snapshot()
	publications := 0
	c.config.Publish = func(context.Context, *Proof) error { publications++; return nil }
	err := errors.Join(ErrUnreachable, ErrInsufficient)
	if got := c.complete(before.Generation, request, verificationResult{err: err}); !errors.Is(got, ErrUnreachable) {
		t.Fatal(got)
	}
	after := c.Snapshot()
	if !after.Ready(time.Now()) || !after.Proof.ExpiresAt.Equal(before.Proof.ExpiresAt) || publications != 0 {
		t.Fatalf("transient renewal revoked or extended proof: %+v publications=%d", after, publications)
	}
	if after.LastError == nil {
		t.Fatal("renewal failure not observable")
	}
	if err := c.InvalidateNetwork(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	if c.Snapshot().Ready(time.Now()) {
		t.Fatal("network change retained proof")
	}
}

func TestRenewalIdentityFailureRevokesProof(t *testing.T) {
	c, _, request := controllerFixture(t)
	if err := c.Enable(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	before := c.Snapshot()
	err := errors.Join(ErrUnreachable, ErrIdentityMismatch, ErrInsufficient)
	_ = c.complete(before.Generation, request, verificationResult{err: err})
	if c.Snapshot().Ready(time.Now()) || !c.Snapshot().Proof.ExpiresAt.IsZero() {
		t.Fatal("identity failure retained proof")
	}
}

func TestRenewalExpiredProofCannotSurviveTransientFailure(t *testing.T) {
	c, _, request := controllerFixture(t)
	if err := c.Enable(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	before := c.Snapshot()
	c.mu.Lock()
	c.snapshot.Proof.ExpiresAt = time.Now().Add(-time.Second)
	c.mu.Unlock()
	_ = c.complete(before.Generation, request, verificationResult{err: ErrUnreachable})
	if c.Snapshot().State != StateExpired || c.Snapshot().Ready(time.Now()) {
		t.Fatal("expired proof survived")
	}
}

func TestRenewalRetriesRecoverWithoutWithdrawal(t *testing.T) {
	c, a, request := controllerFixture(t)
	c.config.RetryDelay = 10 * time.Millisecond
	c.config.ReverifyJitter = func(time.Duration) time.Duration { return 10 * time.Millisecond }
	if err := c.Enable(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.fail = true
	a.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for c.Snapshot().LastError == nil {
		if time.Now().After(deadline) {
			t.Fatal("no renewal attempted")
		}
		time.Sleep(time.Millisecond)
	}
	if !c.Snapshot().Ready(time.Now()) {
		t.Fatal("temporary failure withdrew readiness")
	}
	a.mu.Lock()
	a.fail = false
	a.mu.Unlock()
	for c.Snapshot().LastError != nil {
		if time.Now().After(deadline) {
			t.Fatal("retry did not recover")
		}
		time.Sleep(time.Millisecond)
	}
	if !c.Snapshot().Ready(time.Now()) {
		t.Fatal("recovered quorum not ready")
	}
}

func TestRenewalAttemptCannotOutliveProof(t *testing.T) {
	c, a, request := controllerFixture(t)
	c.config.RetryDelay = 10 * time.Millisecond
	c.config.ReverifyJitter = func(time.Duration) time.Duration { return 10 * time.Millisecond }
	c.config.Publish = func(_ context.Context, proof *Proof) error {
		if proof != nil {
			a.mu.Lock()
			a.block = make(chan struct{})
			a.mu.Unlock()
			c.mu.Lock()
			c.snapshot.Proof.ExpiresAt = time.Now().Add(100 * time.Millisecond)
			c.mu.Unlock()
		}
		return nil
	}
	if err := c.Enable(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !c.Snapshot().Proof.ExpiresAt.IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("blocked renewal kept expired proof")
		}
		time.Sleep(time.Millisecond)
	}
	if c.Snapshot().Ready(time.Now()) {
		t.Fatal("expired quorum ready")
	}
}

func TestRenewalBackoffBounded(t *testing.T) {
	for i, want := range []time.Duration{5, 10, 20, 30, 30, 30} {
		if got := renewalRetryDelay(i+1, time.Minute); got != want*time.Second {
			t.Fatalf("attempt %d: %s", i, got)
		}
	}
	if renewalRetryDelay(10, time.Second) != time.Second {
		t.Fatal("override ceiling ignored")
	}
}
