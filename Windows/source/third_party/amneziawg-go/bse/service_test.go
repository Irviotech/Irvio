// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "testing"

func TestServicePacketization(t *testing.T) {
	p, err := NewPacketizer(1, 2, 1500, 1500, 12, false)
	if err != nil {
		t.Fatal(err)
	}
	caps, err := ParseCapabilities(capsBody(9))
	if err != nil {
		t.Fatal(err)
	}
	d, err := p.Announcement(caps)
	if err != nil || d.CoreCredit != 0 || d.OuterBytes != 112 {
		t.Fatal("service accounting", d.OuterBytes, err)
	}
	c, err := Parse(d.Plaintext)
	if err != nil || len(c.Records) != 1 || c.Records[0].Type != RxCaps {
		t.Fatal("service encoding")
	}
	d, err = p.Dummy()
	if err != nil || d.CoreCredit != 0 || d.OuterBytes != 76 {
		t.Fatal("dummy accounting")
	}
	if err := p.SetPath(100, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Announcement(caps); err == nil {
		t.Fatal("service exceeded PMTU")
	}
	if _, err := p.Announcement(Capabilities{}); err == nil {
		t.Fatal("unpublished capabilities")
	}
}
