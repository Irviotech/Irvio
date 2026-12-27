// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import "testing"

func TestBSETemplateResolution(t *testing.T) {
	exit := Config{Obfuscation: hpFixture(), BSE: bseProfileFixture(t, false)}
	template, err := exit.BSETemplateHash()
	if err != nil {
		t.Fatal(err)
	}
	final, err := exit.ProfileHash()
	if err != nil {
		t.Fatal(err)
	}
	if template == final {
		t.Fatal("template equals resolved profile")
	}
	client := exit
	client.Obfuscation.HeaderProtection = HeaderProtectionKey{}
	if hash, err := client.BSETemplateHash(); err != nil || hash != template {
		t.Fatal("unresolved template mismatch", err)
	}
	if _, err := client.ProfileHash(); err == nil {
		t.Fatal("missing HP accepted as final profile")
	}
	got, err := client.ResolveBSEProfile(exit.Obfuscation.HeaderProtection, template, final)
	if err != nil {
		t.Fatal(err)
	}
	if got.BSE == client.BSE || got.BSE.Domain != client.BSE.Domain {
		t.Fatal("snapshot must copy policy but share budget")
	}
	if !client.Obfuscation.HeaderProtection.isZero() {
		t.Fatal("caller mutated")
	}
	if hash, err := got.ProfileHash(); err != nil || hash != final {
		t.Fatal("resolved mismatch", err)
	}
	other := exit
	other.Obfuscation.HeaderProtection[0] ^= 0x55
	if hash, err := other.BSETemplateHash(); err != nil || hash != template {
		t.Fatal("HP changed template", err)
	}
	if hash, err := other.ProfileHash(); err != nil || hash == final {
		t.Fatal("HP absent from final hash", err)
	}
	for _, pair := range [][2][32]byte{{{}, final}, {template, {}}, {final, template}} {
		if _, err := client.ResolveBSEProfile(exit.Obfuscation.HeaderProtection, pair[0], pair[1]); err == nil {
			t.Fatal("wrong commitment accepted")
		}
	}
	if _, err := client.ResolveBSEProfile(HeaderProtectionKey{}, template, final); err == nil {
		t.Fatal("zero HP accepted")
	}
	if _, err := client.ResolveBSEProfile(other.Obfuscation.HeaderProtection, template, final); err == nil {
		t.Fatal("wrong HP accepted")
	}
	legacy := exit
	legacy.BSE = nil
	if _, err := legacy.BSETemplateHash(); err == nil {
		t.Fatal("legacy accepted as required BSE")
	}
	if _, err := legacy.ResolveBSEProfile(exit.Obfuscation.HeaderProtection, template, final); err == nil {
		t.Fatal("legacy resolved")
	}
}

func TestBSETemplatePreservesWireAndValidation(t *testing.T) {
	base := Config{Obfuscation: hpFixture(), BSE: bseProfileFixture(t, false)}
	want, err := base.BSETemplateHash()
	if err != nil {
		t.Fatal(err)
	}
	changes := []func(*ObfuscationConfig){
		func(c *ObfuscationConfig) { c.JunkPacketCount++ }, func(c *ObfuscationConfig) { c.JunkMax++ },
		func(c *ObfuscationConfig) { c.InitPadding++ }, func(c *ObfuscationConfig) { c.ResponsePadding++ },
		func(c *ObfuscationConfig) { c.CookiePadding++ }, func(c *ObfuscationConfig) { c.TransportPadding++ },
		func(c *ObfuscationConfig) { c.InitHeader++ }, func(c *ObfuscationConfig) { c.ResponseHeader++ },
		func(c *ObfuscationConfig) { c.CookieHeader++ }, func(c *ObfuscationConfig) { c.TransportHeader++ },
	}
	for i, change := range changes {
		c := base
		change(&c.Obfuscation)
		hash, err := c.BSETemplateHash()
		if err != nil || hash == want {
			t.Fatalf("wire change %d: %v", i, err)
		}
	}
	bad := base
	bad.Obfuscation.TransportPadding = 0
	if _, err := bad.BSETemplateHash(); err == nil {
		t.Fatal("HP padding requirement bypassed")
	}
	bad = base
	copy := *base.BSE
	bad.BSE = &copy
	bad.BSE.Domain = nil
	if _, err := bad.BSETemplateHash(); err == nil {
		t.Fatal("missing budget accepted")
	}
}
