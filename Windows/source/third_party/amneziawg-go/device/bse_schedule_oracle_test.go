// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "testing"

// bseScheduleFinishedSuccessfully is used only after all expected useful packets were verified.
func bseScheduleFinishedSuccessfully(before, after BSEStats) bool {
	if after.FailedSchedules != before.FailedSchedules || after.CompletedSchedules < before.CompletedSchedules || after.ExpiredCoverTails < before.ExpiredCoverTails {
		return false
	}
	return after.CompletedSchedules > before.CompletedSchedules || after.ExpiredCoverTails > before.ExpiredCoverTails
}

func TestBSEScheduleTerminalOracle(t *testing.T) {
	before := BSEStats{CompletedSchedules: 48, ExpiredCoverTails: 2, FailedSchedules: 1}
	for _, tc := range []struct {
		name  string
		after BSEStats
		want  bool
	}{
		{"unchanged", before, false},
		{"completed", BSEStats{CompletedSchedules: 49, ExpiredCoverTails: 2, FailedSchedules: 1}, true},
		{"expired-cover-only", BSEStats{CompletedSchedules: 48, ExpiredCoverTails: 3, FailedSchedules: 1}, true},
		{"failed", BSEStats{CompletedSchedules: 48, ExpiredCoverTails: 2, FailedSchedules: 2}, false},
		{"mixed-failure", BSEStats{CompletedSchedules: 49, ExpiredCoverTails: 2, FailedSchedules: 2}, false},
		{"reset", BSEStats{CompletedSchedules: 0, ExpiredCoverTails: 3, FailedSchedules: 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := bseScheduleFinishedSuccessfully(before, tc.after); got != tc.want {
				t.Fatal(got, tc.want)
			}
		})
	}
}
