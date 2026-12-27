// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"sync"
	"testing"
)

func TestBSEFeatureFailureGenerationSnapshot(t *testing.T) {
	var c bseSendCounters
	if c.featureFailureSnapshot() != (BSEFeatureFailure{}) {
		t.Fatal("nonempty initial snapshot")
	}
	a := &bseReceiveContext{peerID: 4, generation: 10}
	c.recordFeatureFailure(a, "PEER_CAPS_NOT_RECEIVED")
	before := c.lastFeatureFailure.Load()
	c.recordFeatureFailure(a, "PEER_CAPS_NOT_RECEIVED")
	if c.lastFeatureFailure.Load() != before {
		t.Fatal("unchanged failure replaced")
	}
	b := &bseReceiveContext{peerID: 5, generation: 11}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; n < 100; n++ {
				if i == 0 {
					c.recordFeatureFailure(a, "PEER_CAPS_NOT_RECEIVED")
				} else {
					c.recordFeatureFailure(b, "FEATURE_NOT_ADVERTISED")
				}
				s := c.featureFailureSnapshot()
				if s != (BSEFeatureFailure{4, 10, "PEER_CAPS_NOT_RECEIVED"}) && s != (BSEFeatureFailure{5, 11, "FEATURE_NOT_ADVERTISED"}) {
					t.Error("torn generation snapshot", s)
				}
			}
		}(i)
	}
	wg.Wait()
	c.recordFeatureFailure(b, "FEATURE_PARAMS_UNUSABLE")
	copy := c.featureFailureSnapshot()
	copy.Reason = "changed"
	if c.featureFailureSnapshot().Reason != "FEATURE_PARAMS_UNUSABLE" {
		t.Fatal("snapshot aliases storage")
	}
}
