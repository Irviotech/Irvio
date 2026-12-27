// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

// BSEFeatureFailure describes the last observed refusal, not the current connection state.
type BSEFeatureFailure struct {
	PeerGeneration uint64
	KeyGeneration  uint64
	Reason         string
}

func (c *bseSendCounters) recordFeatureFailure(context *bseReceiveContext, reason string) {
	if context == nil {
		return
	}
	value := BSEFeatureFailure{PeerGeneration: context.peerID, KeyGeneration: context.generation, Reason: reason}
	for {
		old := c.lastFeatureFailure.Load()
		if old != nil && *old == value {
			return
		}
		if c.lastFeatureFailure.CompareAndSwap(old, &value) {
			return
		}
	}
}

func (c *bseSendCounters) featureFailureSnapshot() BSEFeatureFailure {
	if value := c.lastFeatureFailure.Load(); value != nil {
		return *value
	}
	return BSEFeatureFailure{}
}
