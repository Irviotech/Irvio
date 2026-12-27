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

func TestEpisodeBudgetEpochIsHistorical(t *testing.T) {
	now := time.Unix(100, 0)
	d, _ := NewSendDomain(1000, now.Add(-time.Second))
	e, err := d.admitEpisode(admissionEpisode(), 0, 0, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := d.Observation()
	for i := 0; i < 100; i++ {
		if e.BudgetEpoch() != before.State.Epoch {
			t.Fatal("wrong reservation epoch")
		}
	}
	if d.Observation() != before {
		t.Fatal("observation changed budget")
	}
	if err := d.Reconfigure(2000, now); err != nil {
		t.Fatal(err)
	}
	if e.BudgetEpoch() != before.State.Epoch || d.Observation().State.Epoch == before.State.Epoch {
		t.Fatal("old episode adopted new budget epoch")
	}
	copy := *e
	if copy.BudgetEpoch() != 0 || (*ReservedEpisode)(nil).BudgetEpoch() != 0 {
		t.Fatal("invalid grant exposed epoch")
	}
}
