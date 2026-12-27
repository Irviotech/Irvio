// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package main

import (
	"context"
	"github.com/Irviodotnet/Irvio/internal/privateaccess"
	"github.com/libp2p/go-libp2p/core/peer"
)

func (d *desktopController) setPrivateHostAccess(ctx context.Context, client peer.ID, enabled bool) error {
	if err := d.lockPrivateManagement(ctx); err != nil {
		return err
	}
	defer d.mu.Unlock()
	if d.daemon != nil && d.desiredPrivate.Hosting {
		runtime, ok := d.daemon.(interface {
			SetPrivateHostAccess(context.Context, peer.ID, bool) error
		})
		if !ok {
			return privateaccess.ErrInvalid
		}
		return runtime.SetPrivateHostAccess(ctx, client, enabled)
	}
	return d.privateStore.SetHostAccess(client, enabled)
}
