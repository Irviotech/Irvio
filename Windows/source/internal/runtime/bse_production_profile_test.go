// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"bytes"
	"errors"
	"github.com/Irviodotnet/Irvio/internal/awg"
	"io"
	"testing"
)

func TestBSEProductionHPLifetime(t *testing.T) {
	o, b := runtimeBSEFixture(t)
	o.HeaderProtection = awg.HeaderProtectionKey{}
	input := ProductionConfig{Obfuscation: o, BSE: b}
	first, err := resolveProductionBSE(input, bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if first.Obfuscation.HeaderProtection == (awg.HeaderProtectionKey{}) || input.Obfuscation.HeaderProtection != (awg.HeaderProtectionKey{}) || first.BSE == b || first.BSE.Domain != b.Domain {
		t.Fatal("profile ownership or budget changed")
	}
	reused, err := resolveProductionBSE(first, nil)
	if err != nil || reused.Obfuscation.HeaderProtection != first.Obfuscation.HeaderProtection {
		t.Fatal("existing daemon HP replaced", err)
	}
	second, err := resolveProductionBSE(input, bytes.NewReader(bytes.Repeat([]byte{8}, 32)))
	if err != nil || first.Obfuscation.HeaderProtection == second.Obfuscation.HeaderProtection {
		t.Fatal("independent HP not generated", err)
	}
	if _, err := resolveProductionBSE(input, bytes.NewReader([]byte{1})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("entropy failure ignored", err)
	}
	if _, err := resolveProductionBSE(input, bytes.NewReader(make([]byte, 32))); err == nil {
		t.Fatal("zero HP accepted")
	}
	legacy := ProductionConfig{Obfuscation: DefaultProductionObfuscation()}
	got, err := resolveProductionBSE(legacy, nil)
	if err != nil || got.Obfuscation != legacy.Obfuscation || got.BSE != nil {
		t.Fatal("legacy changed", err)
	}
}

func TestBSEDaemonGeneratesOwnedHP(t *testing.T) {
	o, b := runtimeBSEFixture(t)
	o.HeaderProtection = awg.HeaderProtectionKey{}
	c := DaemonConfig{DataDir: t.TempDir(), Production: &ProductionConfig{Obfuscation: o, BSE: b}, M12: M12Config{Enabled: true}}
	c.Platform = bseHPLifetimePlatform(t)
	c.ProtectedMode = true
	a, err := NewDaemon(c)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewDaemon(c)
	if err != nil {
		t.Fatal(err)
	}
	if a.config.Production.Obfuscation.HeaderProtection == (awg.HeaderProtectionKey{}) || a.config.Production.Obfuscation.HeaderProtection == other.config.Production.Obfuscation.HeaderProtection || c.Production.Obfuscation.HeaderProtection != (awg.HeaderProtectionKey{}) {
		t.Fatal("daemon HP lifetime")
	}
}
