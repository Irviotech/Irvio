// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"crypto/sha256"
	"github.com/Irviodotnet/Irvio/internal/awg"
)

// sessionBSEProfile is copied from authenticated signaling, never from public discovery.
type sessionBSEProfile struct {
	RemoteOuterMTU int
	HP             awg.HeaderProtectionKey
	Template       [sha256.Size]byte
	Resolved       [sha256.Size]byte
}

func (p sessionBSEProfile) resolve(local awg.Config) (awg.Config, error) {
	if local.BSE == nil {
		if p != (sessionBSEProfile{}) {
			return awg.Config{}, ErrInvalidConfig
		}
		return local, nil
	}
	resolved, err := local.ResolveBSEProfile(p.HP, p.Template, p.Resolved)
	if err != nil {
		return awg.Config{}, err
	}
	if p.RemoteOuterMTU != 0 {
		return limitBSEOuter(resolved, p.RemoteOuterMTU)
	}
	return resolved, nil
}
