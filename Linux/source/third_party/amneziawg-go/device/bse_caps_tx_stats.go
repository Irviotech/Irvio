// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

var errBSECapsRateLimit = errors.New("BSE RX_CAPS rate limit")

// BSECapsTXStats counts local attempts, never evidence that a peer received RX_CAPS.
type BSECapsTXStats struct {
	PreclaimPathDeferred                                                                      uint64
	BindAccepted, BindFailed, DeferredBudget, RateExhausted, PathOrKeyRejected, OtherRejected uint64
	QueueDeadline, QueueReplaced, QueueStopped, QueueKeyInvalid, QueueCancelled               uint64
}

type bseCapsTXCounters struct {
	preclaimPath                                                                atomic.Uint64
	accepted, failed, budget, rate, path, other                                 atomic.Uint64
	queueDeadline, queueReplaced, queueStopped, queueKeyInvalid, queueCancelled atomic.Uint64
}

func (c *bseCapsTXCounters) record(err error, bindCalled bool) {
	var retry *bse.RetryError
	switch {
	case err == nil:
		c.accepted.Add(1)
	case bindCalled:
		c.failed.Add(1)
	case errors.Is(err, errBSECapsRateLimit):
		c.rate.Add(1)
	case errors.As(err, &retry):
		c.budget.Add(1)
	case errors.Is(err, bse.ErrSchedule):
		c.path.Add(1)
	default:
		c.other.Add(1)
	}
}

func (c *bseCapsTXCounters) snapshot() BSECapsTXStats {
	return BSECapsTXStats{PreclaimPathDeferred: c.preclaimPath.Load(), BindAccepted: c.accepted.Load(), BindFailed: c.failed.Load(), DeferredBudget: c.budget.Load(), RateExhausted: c.rate.Load(), PathOrKeyRejected: c.path.Load(), OtherRejected: c.other.Load(),
		QueueDeadline: c.queueDeadline.Load(), QueueReplaced: c.queueReplaced.Load(), QueueStopped: c.queueStopped.Load(), QueueKeyInvalid: c.queueKeyInvalid.Load(), QueueCancelled: c.queueCancelled.Load()}
}
