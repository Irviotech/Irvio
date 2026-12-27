// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

// Track before publication; completion includes successful send, rejected send and teardown.
func (c *QueueOutboundElementsContainer) trackBSEOrdinary(s *bseAutoScheduler) {
	if c.bseQueuedFor != nil {
		return
	}
	c.bseQueuedFor = s
	s.ordinaryPending.Add(1)
}

func (c *QueueOutboundElementsContainer) releaseBSEOrdinary() {
	if s := c.bseQueuedFor; s != nil {
		c.bseQueuedFor = nil
		s.ordinaryPending.Add(-1)
	}
}
