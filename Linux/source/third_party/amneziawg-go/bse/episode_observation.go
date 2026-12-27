// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

// BudgetEpoch identifies the original immutable reservation epoch, not current budget state.
func (e *ReservedEpisode) BudgetEpoch() uint64 {
	if e == nil || e.self != e || e.reservation == nil {
		return 0
	}
	return e.reservation.epoch
}
