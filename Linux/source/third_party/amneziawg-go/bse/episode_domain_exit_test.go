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

func TestEpisodeExitRejectsForeignDomain(t *testing.T) {
	now := time.Unix(100, 0)
	owner, _ := NewSendDomain(1000, now.Add(-time.Second))
	other, _ := NewSendDomain(1000, now.Add(-time.Second))
	grant, err := owner.admitEpisode(admissionEpisode(), 0, 3, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer grant.Cancel()
	if err := other.SubmitExit(grant, 3, nil, func() error { t.Fatal("foreign domain sent"); return nil }); !errors.Is(err, ErrReservation) {
		t.Fatal(err)
	}
	if err := owner.SubmitExit(grant, 3, nil, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	state, err := owner.State(now)
	if err != nil || state.ReservedHundredths != 0 || state.TokenHundredths != 2700 {
		t.Fatal(state, err)
	}
}
