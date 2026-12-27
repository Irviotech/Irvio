// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build !windows

package bseclock

import "time"

// Now retains the platform monotonic time source outside Windows.
func Now() (time.Time, error) { return time.Now(), nil }
