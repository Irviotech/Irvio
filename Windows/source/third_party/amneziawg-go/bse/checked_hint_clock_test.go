// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"errors"
	"testing"
	"time"
)

func TestCheckedHintClockAdmissionEpoch(t *testing.T) {
	fixture, now := coverFixture(t)
	clock := func() (time.Time, error) { return now, nil }
	k, err := newKeyCapabilitiesClock(fixture.local, Capabilities{}, fixture.hints.policy, clock)
	if err != nil {
		t.Fatal(err)
	}
	k.Activate(true)
	d, err := newSendDomainClock(1_000_000, clock)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if !k.AcceptHint(hintBody(0, 400), 1, time.Now()) {
		t.Fatal("hint rejected")
	}
	proposal, err := k.SampleCoverEpisodeNow(catalogProfile(100), Active, 100, 256)
	if err != nil {
		t.Fatal(err)
	}
	hint, ok := proposal.SelectedHint()
	if !ok || !hint.ExpiresAt.Equal(now.Add(400*time.Millisecond)) {
		t.Fatal("wrong epoch", hint)
	}
	grant, err := d.AdmitEpisode(proposal, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !grant.start.Equal(now) {
		t.Fatal("domain and hint clocks differ")
	}
	if err := grant.Cancel(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(400 * time.Millisecond)
	if _, ok := k.PeekHint(time.Now()); ok {
		t.Fatal("expired hint remained live")
	}
}

func TestCheckedHintClockFaultInvalidatesPending(t *testing.T) {
	for _, action := range []string{"accept", "peek", "take", "sample", "backward"} {
		t.Run(action, func(t *testing.T) {
			fixture, now := coverFixture(t)
			fail := false
			cause := errors.New("hint clock failure")
			reads := 0
			k, err := newKeyCapabilitiesClock(fixture.local, Capabilities{}, fixture.hints.policy, func() (time.Time, error) {
				reads++
				if fail && action != "backward" {
					return time.Time{}, cause
				}
				return now, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			k.Activate(true)
			if !k.AcceptHint(hintBody(0, 400), 1, time.Now()) {
				t.Fatal("initial hint")
			}
			hint, ok := k.PeekHint(time.Now())
			if !ok {
				t.Fatal("missing hint")
			}
			fail = true
			switch action {
			case "accept":
				if k.AcceptHint(hintBody(0, 400), 2, time.Now()) {
					t.Fatal("faulted accept")
				}
			case "peek":
				if _, ok := k.PeekHint(time.Now()); ok {
					t.Fatal("faulted peek")
				}
			case "take":
				if _, ok := k.TakeHint(time.Now()); ok {
					t.Fatal("faulted take")
				}
			case "sample":
				if _, err := k.SampleCoverEpisodeNow(catalogProfile(100), Active, 100, 256); !errors.Is(err, cause) {
					t.Fatal(err)
				}
			case "backward":
				now = now.Add(-time.Nanosecond)
				if _, ok := k.PeekHint(time.Now()); ok {
					t.Fatal("backwards accepted")
				}
			}
			count := reads
			fail = false
			now = now.Add(time.Second)
			if k.ConsumeHint(hint) || k.AcceptHint(hintBody(0, 400), 3, time.Now()) {
				t.Fatal("revived hint")
			}
			if _, err := k.EncodeHint(fixture.hints.policy, 0, 100); err == nil {
				t.Fatal("faulted sender")
			}
			if reads != count || !k.hints.pending.ExpiresAt.IsZero() {
				t.Fatal("fault not latched")
			}
		})
	}
}
