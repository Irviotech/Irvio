// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestRequiredFeaturesExactKeyAndParameters(t *testing.T) {
	local, _ := ParseCapabilities(capsBody(9))
	body := capsBody(1)
	binary.BigEndian.PutUint16(body[30:], 500)
	required, _ := ParseCapabilities(body)
	for _, variant := range []string{"missing", "absent", "identity", "revision", "duration", "matching"} {
		t.Run(variant, func(t *testing.T) {
			k, err := NewKeyCapabilitiesRequired(local, required)
			if err != nil {
				t.Fatal(err)
			}
			k.Activate(true)
			if !errors.Is(k.CanSendUseful(), ErrFeatureUnconfirmed) {
				t.Fatal("unconfirmed data allowed")
			}
			if _, ok := k.ClaimFirst(); !ok {
				t.Fatal("required feature blocked first RX_CAPS")
			}
			remote := capsBody(1)
			switch variant {
			case "absent":
				remote = []byte{1, 0, 0, 0}
			case "identity":
				remote[10] = 2
			case "revision":
				remote[29] = 2
			case "duration":
				binary.BigEndian.PutUint16(remote[30:], 499)
			}
			if variant != "missing" && k.Accept(remote) != CapsAccepted {
				t.Fatal("caps rejected")
			}
			wantReason := "FEATURE_PARAMS_UNUSABLE"
			switch variant {
			case "missing":
				wantReason = "PEER_CAPS_NOT_RECEIVED"
			case "absent":
				wantReason = "FEATURE_NOT_ADVERTISED"
			case "matching":
				wantReason = ""
			}
			if reason, err := k.UsefulSendStatus(); reason != wantReason || err != k.CanSendUseful() {
				t.Fatalf("status = %q, %v; want %q and compatible error", reason, err, wantReason)
			}
			if variant == "matching" {
				if err := k.CanSendUseful(); err != nil {
					t.Fatal(err)
				}
				next, _ := NewKeyCapabilitiesRequired(local, required)
				next.Activate(true)
				if next.CanSendUseful() != ErrFeatureUnconfirmed {
					t.Fatal("old capability crossed rekey")
				}
			} else if k.CanSendUseful() != ErrFeatureUnconfirmed {
				t.Fatal("mismatch allowed useful data")
			}
			k.Retire()
			if k.CanSendUseful() == nil {
				t.Fatal("retired key permitted data")
			}
		})
	}
}

func TestRequiredFeaturesDefaultsAndUnknown(t *testing.T) {
	local, _ := ParseCapabilities([]byte{1, 0, 0, 0})
	k, err := NewKeyCapabilities(local)
	if err != nil || k.CanSendUseful() != nil {
		t.Fatal("base data now requires RX_CAPS", err)
	}
	unknown := capsBody(1)
	unknown[5] = 2
	c, err := ParseCapabilities(unknown)
	if err != nil {
		t.Fatal("unknown advertised capability must remain ignorable", err)
	}
	if c.ValidateRequired() == nil {
		t.Fatal("unsupported required extension")
	}
	if _, err := NewKeyCapabilitiesRequired(local, c); err == nil {
		t.Fatal("unknown required accepted")
	}
}
