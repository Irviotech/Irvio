// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "testing"

func TestCoverHintStatusCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name         string
		id, duration uint16
		disabled     bool
		want         string
	}{
		{"accepted", 7, 500, false, ""},
		{"duration", 7, 501, false, "FEATURE_PARAMS_UNUSABLE"},
		{"zero", 7, 0, false, "FEATURE_PARAMS_UNUSABLE"},
		{"alias", 8, 100, false, "FEATURE_LOCAL_DENIED"},
		{"disabled", 0, 100, true, "FEATURE_LOCAL_DENIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, now := coverFixture(t)
			legacy, _ := coverFixture(t)
			if tc.disabled {
				k.hints.policy = CoverPolicy{}
				legacy.hints.policy = CoverPolicy{}
			}
			body := hintBody(tc.id, tc.duration)
			got := k.AcceptHintStatus(body, 1, now)
			if got != tc.want || legacy.AcceptHint(body, 1, now) != (got == "") {
				t.Fatalf("status %q, want %q", got, tc.want)
			}
			if k.AcceptHintStatus(body, 1, now) != "KEY_OR_COUNTER_STALE" {
				t.Fatal("rejected hint lost replay fence")
			}
			a, aok := k.TakeHint(now)
			b, bok := legacy.TakeHint(now)
			if a != b || aok != bok {
				t.Fatal("diagnostic altered pending hint")
			}
		})
	}
}
