// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import "testing"

func bseHPLifetimePlatform(t *testing.T) DaemonPlatformConfig {
	return DaemonPlatformConfig{JournalDirectory: t.TempDir()}
}
