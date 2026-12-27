// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "errors"

// ErrCoverTailExpired means all useful packets reached Bind successfully but cover slots expired.
var ErrCoverTailExpired = errors.New("BSE cover tail expired after useful sends")
