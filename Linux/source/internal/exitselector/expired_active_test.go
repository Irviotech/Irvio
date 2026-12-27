// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitselector

import (
	"testing"
	"time"
)

func TestSelectorExpiredActiveRefreshesWithoutPeerSuppression(t *testing.T) {
	h := newSelectorHarness(t, false)
	candidate := h.candidates(t, 1)[0]
	candidate.ExpiresAt = h.now.Add(30 * time.Second)
	h.respondBatch(t, candidate)
	initial := waitConnectorCall(t, h.connector.calls)
	connection := newFakeExitConnection()
	connectSuccess(initial, connection)
	waitSelectorEvent(t, h.selector.Events(), EventActivePromoted)
	refresh := waitProviderCall(t, h.provider.calls)
	refresh.response <- providerResponse{batch: CandidateBatch{Country: "DE", GeneratedAt: h.clock.Now(), AvailablePeerCount: 1}}
	waitSelectorEvent(t, h.selector.Events(), EventBackgroundRefreshCompleted)
	h.clock.advance(35 * time.Second)
	connection.events <- ConnectionEvent{Type: ConnectionDisconnected}
	waitSelectorEvent(t, h.selector.Events(), EventSamePeerRecoveryExpired)
	select {
	case <-h.connector.calls:
		t.Fatal("expired metadata reached connector")
	default:
	}
	fresh := candidate
	fresh.GeneratedAt = h.clock.Now()
	fresh.ExpiresAt = fresh.GeneratedAt.Add(30 * time.Second)
	h.respondBatch(t, fresh)
	next := waitConnectorCall(t, h.connector.calls)
	if next.candidate != fresh {
		t.Fatal("fresh same-epoch candidate was not used")
	}
	connectSuccess(next, newFakeExitConnection())
	waitSelectorEvent(t, h.selector.Events(), EventActivePromoted)
	if got := h.selector.Current(); got.Active == nil || got.Active.Candidate.PeerID != candidate.PeerID {
		t.Fatal("recovery changed target", got)
	}
}

func TestSelectorActualRecoveryFailureStillSuppressesFreshMetadata(t *testing.T) {
	h := newSelectorHarness(t, false)
	candidate := h.candidates(t, 1)[0]
	h.respondBatch(t, candidate)
	initial := waitConnectorCall(t, h.connector.calls)
	connection := newFakeExitConnection()
	connectSuccess(initial, connection)
	waitSelectorEvent(t, h.selector.Events(), EventActivePromoted)
	refresh := waitProviderCall(t, h.provider.calls)
	refresh.response <- providerResponse{batch: CandidateBatch{Country: "DE", GeneratedAt: h.clock.Now(), AvailablePeerCount: 1}}
	waitSelectorEvent(t, h.selector.Events(), EventBackgroundRefreshCompleted)
	connection.events <- ConnectionEvent{Type: ConnectionDisconnected}
	recovery := waitConnectorCall(t, h.connector.calls)
	connectFailure(recovery, OutcomeUnavailable)
	waitSelectorEvent(t, h.selector.Events(), EventSamePeerRecoveryExpired)
	fresh := candidate
	fresh.GeneratedAt = h.clock.Now()
	fresh.ExpiresAt = fresh.GeneratedAt.Add(time.Hour)
	h.respondBatch(t, fresh)
	waitSelectorEvent(t, h.selector.Events(), EventNoExitAvailable)
	select {
	case <-h.connector.calls:
		t.Fatal("fresh timestamps bypassed actual peer failure suppression")
	default:
	}
}

func TestSelectorReplacedLocalCandidateDoesNotSuppressRoute(t *testing.T) {
	h := newSelectorHarness(t, false)
	candidate := h.candidates(t, 1)[0]
	h.respondBatch(t, candidate)
	connection := newFakeExitConnection()
	connectSuccess(waitConnectorCall(t, h.connector.calls), connection)
	waitSelectorEvent(t, h.selector.Events(), EventActivePromoted)
	refresh := waitProviderCall(t, h.provider.calls)
	refresh.response <- providerResponse{batch: CandidateBatch{Country: "DE", GeneratedAt: h.clock.Now(), AvailablePeerCount: 1}}
	waitSelectorEvent(t, h.selector.Events(), EventBackgroundRefreshCompleted)
	connection.events <- ConnectionEvent{Type: ConnectionDisconnected}
	connectFailure(waitConnectorCall(t, h.connector.calls), OutcomeCandidateStale)
	waitSelectorEvent(t, h.selector.Events(), EventSamePeerRecoveryExpired)
	fresh := candidate
	fresh.GeneratedAt = fresh.GeneratedAt.Add(time.Millisecond)
	h.respondBatch(t, fresh)
	next := waitConnectorCall(t, h.connector.calls)
	if next.candidate != fresh {
		t.Fatal("fresh local metadata was not used")
	}
	connectSuccess(next, newFakeExitConnection())
	waitSelectorEvent(t, h.selector.Events(), EventActivePromoted)
}
