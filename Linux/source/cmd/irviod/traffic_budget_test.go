// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import "testing"

func TestProductBSEAutomaticBudget(t *testing.T) {
	p, err := newProductBSE(true, false, 0, 1400)
	if err != nil {
		t.Fatal(err)
	}
	if !p.BSE.Domain.TrafficFunded() || p.Obfuscation.JunkPacketCount != 0 {
		t.Fatal("automatic profile missing")
	}
	if err := enableControlledBSEScheduler(p); err == nil {
		t.Fatal("capacity based holding enabled")
	}
}
