// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEModePolicySnapshotAndWireIdentity(t *testing.T) {
	p := bseProfileFixture(t, false)
	before, err := (Config{Obfuscation: hpFixture(), BSE: p}).ProfileHash()
	if err != nil {
		t.Fatal(err)
	}
	p.ModePolicy = bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024}
	snapshot, err := SnapshotBSE(hpFixture(), p)
	if err != nil {
		t.Fatal(err)
	}
	after, err := (Config{Obfuscation: hpFixture(), BSE: snapshot}).ProfileHash()
	if err != nil || before != after {
		t.Fatal("local policy changed wire identity", err)
	}
	p.ModePolicy.ActivityWindow = 0
	if snapshot.ModePolicy.ActivityWindow != time.Second {
		t.Fatal("caller mutated snapshot")
	}
	if _, err := SnapshotBSE(hpFixture(), p); err == nil {
		t.Fatal("invalid policy accepted")
	}
}
