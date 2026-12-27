// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

// BSEEpisodeAdmission is the last successful admission context, not current readiness.
type BSEEpisodeAdmission struct {
	PeerGeneration, KeyGeneration, EndpointEpoch, BudgetEpoch, BudgetDomainID uint64
}

func (c *bseSendCounters) recordEpisodeAdmission(value BSEEpisodeAdmission) {
	for {
		old := c.lastEpisodeAdmission.Load()
		if old != nil && *old == value {
			return
		}
		if c.lastEpisodeAdmission.CompareAndSwap(old, &value) {
			return
		}
	}
}

func (c *bseSendCounters) episodeAdmissionSnapshot() BSEEpisodeAdmission {
	if value := c.lastEpisodeAdmission.Load(); value != nil {
		return *value
	}
	return BSEEpisodeAdmission{}
}
