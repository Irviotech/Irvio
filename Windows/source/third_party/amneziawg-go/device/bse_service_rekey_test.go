// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"
	"time"
)

func TestBSECapsWindowSurvivesRekey(t *testing.T) {
	p, _ := bseLifecyclePeer(t)
	now := time.Now()
	for i := 0; i < 3; i++ {
		key := deriveBSEKey(t, p, true)
		if _, ok := p.claimBSECaps(key); !ok {
			t.Fatal("first claim missing")
		}
		if !p.bseCapsWindow.allow(now) {
			t.Fatal("early rate rejection")
		}
	}
	key := deriveBSEKey(t, p, true)
	if _, ok := p.claimBSECaps(key); !ok {
		t.Fatal("new key has no initial request")
	}
	if p.bseCapsWindow.allow(now.Add(time.Second)) {
		t.Fatal("rekey reset service window")
	}
}
