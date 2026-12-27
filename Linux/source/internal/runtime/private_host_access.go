// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package runtime

import (
	"context"
	"errors"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

func (d *Daemon) PrivateHostAccessAddress() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s := d.privateAdminExit
	if s == nil || s.config.PrivateAccess == nil {
		return ""
	}
	for _, address := range s.config.TUNAddresses {
		if address.Addr().Is4() {
			return address.Addr().String()
		}
	}
	return ""
}

func (d *Daemon) SetPrivateHostAccess(ctx context.Context, client peer.ID, enabled bool) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	d.closeMu.Lock()
	defer d.closeMu.Unlock()
	d.mu.RLock()
	s := d.privateAdminExit
	d.mu.RUnlock()
	if s == nil || s.config.PrivateAccess == nil {
		return ErrNotStarted
	}
	p, ok := s.plane.(interface{ refreshHostAccess(context.Context) error })
	if !ok {
		return ErrInvalidConfig
	}
	err := s.config.PrivateAccess.SetHostAccess(ctx, client, enabled, func() error { return p.refreshHostAccess(ctx) })
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return errors.Join(err, s.lifecycle.RevokeClient(cleanup, client))
	}
	return nil
}
