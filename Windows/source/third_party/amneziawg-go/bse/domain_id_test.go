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

func TestDomainDiagnosticIdentity(t *testing.T) {
	now := time.Unix(100, 0)
	a, err := NewSendDomain(1000, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSendDomain(1000, now)
	if err != nil {
		t.Fatal(err)
	}
	id := a.DiagnosticID()
	if id == 0 || id == b.DiagnosticID() {
		t.Fatal("domains alias")
	}
	if err := a.Reconfigure(2000, now); err != nil {
		t.Fatal(err)
	}
	if a.DiagnosticID() != id || a.Observation().State.Epoch != 2 {
		t.Fatal("epoch changed domain identity")
	}
	var absent *SendDomain
	if absent.DiagnosticID() != 0 {
		t.Fatal("absent domain has identity")
	}
}
