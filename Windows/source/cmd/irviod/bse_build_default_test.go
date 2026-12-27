// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import "testing"

func TestBSEBuildDefaultProfile(t *testing.T) {
	profile, err := newProductBSE(buildDefaultBSE, false, 0, 1400)
	if err != nil {
		t.Fatal(err)
	}
	if !buildDefaultBSE {
		if profile != nil {
			t.Fatal("standard build enabled BSE")
		}
		return
	}
	if profile == nil || profile.BSE == nil || !profile.BSE.Domain.TrafficFunded() || profile.BSE.ControlledScheduler {
		t.Fatal("BSE build must use automatic cover without controlled scheduling")
	}
}
