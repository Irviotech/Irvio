// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package reachability

import "golang.org/x/sys/windows"

func retryableWindowsSocketError(err error) bool {
	return err == windows.WSAECONNRESET || err == windows.WSAECONNREFUSED || err == windows.WSAECONNABORTED
}
