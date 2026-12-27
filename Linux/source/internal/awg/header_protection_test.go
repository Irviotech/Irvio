// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/Irviodotnet/Irvio/internal/icesession"
)

func hpFixture() ObfuscationConfig {
	c := testObfuscation()
	c.CookiePadding = 16
	c.TransportPadding = 25
	// Deterministic public fixture material, never used by a deployed endpoint.
	for i := range c.HeaderProtection {
		c.HeaderProtection[i] = byte(i + 1)
	}
	return c
}

func TestHeaderProtectionThroughIRVIOBind(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			outer := netip.MustParseAddr(host)
			network := icesession.NetworkUDP4
			if outer.Is6() {
				network = icesession.NetworkUDP6
			}
			pair := newAWGTestPairWithMuxes(t, newDataMux(t, outer, false), newDataMux(t, outer, false), outer, outer, "10.90.1.1", "10.90.1.2", network, hpFixture())
			pair.establishHandshake(t)
			pair.sendBothDirections(t)
			if err := pair.a.TriggerHandshake(pair.publicB); err != nil {
				t.Fatal(err)
			}
			pair.sendBothDirections(t)
		})
	}
}

func TestHeaderProtectionValidationAndProfile(t *testing.T) {
	legacy := testObfuscation()
	h, err := ObfuscationProfileHash(legacy)
	if err != nil || hex.EncodeToString(h[:]) != "68db547e29b0be789a01f40ae17cf955c4896734622f3a0bd8676c0f1e7c4058" {
		t.Fatal("legacy hash changed", err)
	}
	hp := hpFixture()
	first, err := ObfuscationProfileHash(hp)
	if err != nil {
		t.Fatal(err)
	}
	hp.HeaderProtection[0]++
	second, err := ObfuscationProfileHash(hp)
	if err != nil || first == second || first == h {
		t.Fatal("HP not bound to profile", err)
	}
	for i := 0; i < 4; i++ {
		c := hpFixture()
		fields := []*uint16{&c.InitPadding, &c.ResponsePadding, &c.CookiePadding, &c.TransportPadding}
		*fields[i] = 11
		if err := c.validate(); err == nil {
			t.Fatal("short HP nonce padding accepted", i)
		}
	}
}

func TestHeaderProtectionRedaction(t *testing.T) {
	c := hpFixture()
	secret := hex.EncodeToString(c.HeaderProtection[:])
	for _, s := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(s, secret) || !strings.Contains(s, "redacted HP key") {
			t.Fatal("secret formatting")
		}
	}
	if fmt.Sprintf("%x", c.HeaderProtection) != hex.EncodeToString([]byte("[redacted HP key]")) {
		t.Fatal("hex formatting bypassed redaction")
	}
	b, err := json.Marshal(c)
	if err != nil || strings.Contains(string(b), secret) || !strings.Contains(string(b), "redacted HP key") {
		t.Fatal("JSON redaction", err)
	}
}
