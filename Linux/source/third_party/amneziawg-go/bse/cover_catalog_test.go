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

func catalogProfile(size uint32) ScheduleProfile {
	m := ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: time.Millisecond, MaxInterval: time.Millisecond, MinOuterBytes: size, MaxOuterBytes: size}
	return ScheduleProfile{Active: m, Bulk: m}
}

func TestCoverCatalogSelectionAndOwnership(t *testing.T) {
	k, now := coverFixture(t)
	entries := []CoverSchedule{{7, catalogProfile(200)}}
	policy, err := k.hints.policy.WithSchedules(entries)
	if err != nil {
		t.Fatal(err)
	}
	k.hints.policy = policy
	entries[0].Profile = catalogProfile(300)
	if err := policy.ValidateSchedules(k.local, 100, 256, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.WithSchedules(entries); err == nil {
		t.Fatal("catalog silently redefined")
	}
	if !k.AcceptHint(hintBody(7, 400), 1, now) {
		t.Fatal("hint")
	}
	e, err := k.SampleCoverEpisode(catalogProfile(100), Active, 100, 256, now)
	if err != nil || e.Slots()[0].OuterBytes != 200 {
		t.Fatal(e, err)
	}
	hint, ok := e.SelectedHint()
	if !ok || hint.ProfileID != 7 || !e.deadline.Equal(now.Add(400*time.Millisecond)) {
		t.Fatal(e, hint, ok)
	}
	if _, ok := k.PeekHint(now); !ok {
		t.Fatal("sampling consumed hint")
	}
	if !k.ConsumeHint(hint) {
		t.Fatal("consume")
	}
	e, err = k.SampleCoverEpisode(catalogProfile(100), Active, 100, 256, now)
	if err != nil || e.Slots()[0].OuterBytes != 100 {
		t.Fatal("default not restored", err)
	}
}

func TestCoverCatalogRejectsUnboundAndUnsafeProfiles(t *testing.T) {
	k, _ := coverFixture(t)
	for _, entries := range [][]CoverSchedule{{{0, catalogProfile(200)}}, {{8, catalogProfile(200)}}, {{7, catalogProfile(200)}, {7, catalogProfile(200)}}, {{7, ScheduleProfile{}}}} {
		if _, err := k.hints.policy.WithSchedules(entries); err == nil {
			t.Fatal("unsafe binding")
		}
	}
	policy, err := k.hints.policy.WithSchedules([]CoverSchedule{{7, catalogProfile(300)}})
	if err != nil {
		t.Fatal(err)
	}
	if policy.ValidateSchedules(k.local, 100, 256, 0) == nil {
		t.Fatal("path bound bypassed")
	}
	wrong, _ := ParseCapabilities(capsBody(2))
	if policy.ValidateSchedules(wrong, 100, 1500, 0) == nil {
		t.Fatal("wrong receive catalog")
	}
	profile := catalogProfile(200)
	profile.Idle, profile.IdleBytesPerSecond = profile.Active, 1000
	policy, err = k.hints.policy.WithSchedules([]CoverSchedule{{7, profile}})
	if err != nil {
		t.Fatal(err)
	}
	if policy.ValidateSchedules(k.local, 100, 256, 500) == nil {
		t.Fatal("alias increased idle quota")
	}
	if err := policy.ValidateSchedules(k.local, 100, 256, 1000); err != nil {
		t.Fatal(err)
	}
}

func TestCoverCatalogExpiredAndUnboundHintsKeepDefault(t *testing.T) {
	k, now := coverFixture(t)
	k.AcceptHint(hintBody(7, 400), 1, now)
	e, err := k.SampleCoverEpisode(catalogProfile(100), Active, 100, 256, now)
	if err != nil || e.Slots()[0].OuterBytes != 100 {
		t.Fatal(err)
	}
	if _, ok := e.SelectedHint(); ok {
		t.Fatal("unbound alias selected")
	}
	k.hints.policy, _ = k.hints.policy.WithSchedules([]CoverSchedule{{7, catalogProfile(200)}})
	e, err = k.SampleCoverEpisode(catalogProfile(100), Active, 100, 256, now.Add(time.Second))
	if err != nil || e.Slots()[0].OuterBytes != 100 {
		t.Fatal("expired hint affected selection", err)
	}
}
