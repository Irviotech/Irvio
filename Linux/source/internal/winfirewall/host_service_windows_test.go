// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package winfirewall

import (
	"net/netip"
	"testing"
)

func TestHostServiceJournalScope(t *testing.T) {
	s := testControlScope()
	s.HostService = true
	s.Endpoint = netip.MustParseAddrPort("10.17.0.1:22")
	s.Pool = netip.MustParsePrefix("10.17.0.2/32")
	if err := validateControlRecord(controlRecord{Version: 1, Rule: &s}); err != nil {
		t.Fatal(err)
	}
	if !s.control().hostService {
		t.Fatal("recovery lost service scope")
	}
	for _, prefix := range []string{"10.17.0.0/24", "10.17.0.1/32"} {
		s.Pool = netip.MustParsePrefix(prefix)
		if validateControlRecord(controlRecord{Version: 1, Rule: &s}) == nil {
			t.Fatalf("accepted scope %s", prefix)
		}
	}
	s.Pool = netip.MustParsePrefix("10.17.0.2/32")
	s.Endpoint = netip.MustParseAddrPort("10.17.0.1:445")
	if validateControlRecord(controlRecord{Version: 1, Rule: &s}) == nil {
		t.Fatal("accepted unsupported service")
	}
}
