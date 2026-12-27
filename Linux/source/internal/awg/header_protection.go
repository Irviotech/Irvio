// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

// HeaderProtectionKey is Device-wide mask material, distinct from AWG identity keys.
type HeaderProtectionKey [32]byte

func (k HeaderProtectionKey) isZero() bool               { return k == HeaderProtectionKey{} }
func (HeaderProtectionKey) String() string               { return "[redacted HP key]" }
func (HeaderProtectionKey) GoString() string             { return "[redacted HP key]" }
func (HeaderProtectionKey) MarshalJSON() ([]byte, error) { return []byte(`"[redacted HP key]"`), nil }
