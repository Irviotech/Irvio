// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "testing"

func TestCoverHintSenderCapabilityGate(t *testing.T) {
	k, _ := coverFixture(t)
	binding := k.hints.policy
	if _, err := k.EncodeHint(binding, 7, 100); err != ErrFeatureUnconfirmed {
		t.Fatal("missing receiver capability", err)
	}
	if _, err := k.EncodeHint(binding, 0, 100); err != nil {
		t.Fatal("default requires RX_CAPS", err)
	}
	if k.Accept(capsBody(2)) != CapsAccepted {
		t.Fatal("fixture")
	}
	if _, err := k.EncodeHint(binding, 7, 100); err != ErrFeatureUnconfirmed {
		t.Fatal("wrong catalog", err)
	}
	k, _ = coverFixture(t)
	k.Accept(capsBody(1))
	for _, id := range []uint16{0, 7} {
		body, err := k.EncodeHint(binding, id, 100)
		if err != nil {
			t.Fatal(err)
		}
		packetizer, _ := NewPacketizer(1, 1, 1500, 1500, 12, false)
		frame, err := packetizer.CoverHintDatagram(body)
		if err != nil || frame.CoreCredit != 0 || frame.OuterBytes != 88 {
			t.Fatal(frame, err)
		}
		parsed, err := Parse(frame.Plaintext)
		if err != nil || len(parsed.Records) != 1 || parsed.Records[0].Type != Control {
			t.Fatal(parsed, err)
		}
	}
	for _, pair := range [][2]uint16{{7, 501}, {8, 100}, {0, 0}, {0, 1001}} {
		if _, err := k.EncodeHint(binding, pair[0], pair[1]); err == nil {
			t.Fatal("invalid request", pair)
		}
	}
	k.Supersede()
	if _, err := k.EncodeHint(binding, 0, 100); err == nil {
		t.Fatal("old key sent hint")
	}
}
