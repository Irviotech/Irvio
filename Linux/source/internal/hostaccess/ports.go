// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package hostaccess

func Ports() [3]uint16           { return [3]uint16{22, 3389, 5900} }
func AllowsTCP(port uint16) bool { return port == 22 || port == 3389 || port == 5900 }
