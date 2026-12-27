// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"errors"
	"testing"
)

func TestBSEDaemonConfigurationSnapshot(t *testing.T) {
	o, b := runtimeBSEFixture(t)
	c := DaemonConfig{DataDir: t.TempDir(), Production: &ProductionConfig{Obfuscation: o, BSE: b}}
	if _, err := NewDaemon(c); !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("unagreed BSE mode accepted", err)
	}
	c.M12.Enabled = true
	d, err := NewDaemon(c)
	if err != nil {
		t.Fatal(err)
	}
	if d.config.Production.BSE == b || d.config.Production.BSE.Domain != b.Domain {
		t.Fatal("profile aliased or budget duplicated")
	}
	b.OuterMTU = 1
	if d.config.Production.BSE.OuterMTU != 1400 {
		t.Fatal("caller mutation changed live profile")
	}
}
