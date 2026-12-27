// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	irvioruntime "github.com/Irviodotnet/Irvio/internal/runtime"
	"github.com/Irviodotnet/Irvio/internal/splittunnel"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
)

func (d *desktopController) SplitTunnel(ctx context.Context, update *localv1.SplitTunnelPolicy) (*localv1.SplitTunnelState, error) {
	if ctx == nil {
		return nil, irvioruntime.ErrInvalidConfig
	}
	if !d.mu.TryLock() {
		return nil, irvioruntime.ErrInvalidState
	}
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.openSplitStoreLocked(); err != nil {
		return nil, err
	}
	if update != nil {
		if _, err := d.splitStore.Set(update.Enabled, update.Domains); err != nil {
			return nil, err
		}
	}
	p, err := d.splitStore.Snapshot()
	if err != nil {
		return nil, err
	}
	state := &localv1.SplitTunnelState{Saved: &localv1.SplitTunnelPolicy{Enabled: p.Enabled(), Domains: p.Domains()}}
	if d.splitSession != "" {
		active, err := d.splitJournal.Snapshot()
		if err != nil {
			return nil, err
		}
		state.ActiveEnabled = active.Policy.Enabled()
		state.PendingNextConnection = p.Digest() != active.Policy.Digest()
	} else if d.desiredCountry != "" || d.desiredPrivate.Target != "" {
		state.PendingNextConnection = p.Enabled()
	}
	return state, nil
}

func (d *desktopController) openSplitStoreLocked() error {
	if d.closed {
		return irvioruntime.ErrClosed
	}
	if d.splitStore != nil {
		return nil
	}
	store, err := splittunnel.Open(d.dataDir)
	if err == nil {
		d.splitStore = store
	}
	return err
}

func (d *desktopController) splitDirectory() string { return filepath.Dir(d.intent.Path) }

func (d *desktopController) openSplitJournalLocked() error {
	if d.splitJournal != nil {
		return nil
	}
	if d.intent.Path == "" {
		return irvioruntime.ErrInvalidConfig
	}
	j, err := splittunnel.OpenActive(d.splitDirectory())
	if err == nil {
		d.splitJournal = j
	}
	return err
}

// freezeSplitLocked reads preferences only on explicit CONNECT, never during recovery.
func (d *desktopController) freezeSplitLocked() error {
	if err := d.openSplitStoreLocked(); err != nil {
		return err
	}
	p, err := d.splitStore.Snapshot()
	if err != nil {
		return err
	}
	if d.splitSession != "" {
		return splittunnel.ErrStale
	}
	if !p.Enabled() {
		return nil
	}
	if err := d.openSplitJournalLocked(); err != nil {
		return err
	}
	state, err := d.splitJournal.Begin(p)
	if err == nil {
		d.splitSession = state.ID
	}
	return err
}

func (d *desktopController) restoreSplitLocked(id string) error {
	if id == "" {
		d.splitSession = ""
		return nil
	}
	if err := d.openSplitJournalLocked(); err != nil {
		return err
	}
	state, err := d.splitJournal.Snapshot()
	if err != nil {
		return err
	}
	if state.ID != id || !state.Policy.Enabled() {
		return splittunnel.ErrStale
	}
	d.splitSession = id
	return nil
}

func (d *desktopController) configureSplitLocked(config *irvioruntime.ProductionConfig) error {
	if d.splitSession == "" {
		return nil
	}
	if config == nil || d.splitJournal == nil {
		return irvioruntime.ErrInvalidConfig
	}
	state, err := d.splitJournal.Snapshot()
	if err != nil {
		return err
	}
	if state.ID != d.splitSession || !state.Policy.Enabled() {
		return splittunnel.ErrStale
	}
	config.SplitJournal, config.SplitSessionID, config.SplitDirectory = d.splitJournal, state.ID, d.splitDirectory()
	return nil
}

// clearSplitLocked runs only after successful OS teardown, including interrupted Disconnect.
func (d *desktopController) clearSplitLocked() error {
	if d.splitJournal == nil {
		_, err := os.Lstat(filepath.Join(d.splitDirectory(), splittunnel.ActiveFilename))
		if errors.Is(err, os.ErrNotExist) {
			d.splitSession = ""
			return nil
		}
		if err != nil {
			return err
		}
		if err := d.openSplitJournalLocked(); err != nil {
			return err
		}
	}
	state, err := d.splitJournal.Snapshot()
	if err != nil {
		return err
	}
	if state.ID != "" {
		if err := d.splitJournal.Clear(state.ID); err != nil {
			return err
		}
	}
	d.splitSession = ""
	return nil
}

func (d *desktopController) recoverSplitOSLocked(ctx context.Context) error {
	id := d.splitSession
	if id == "" {
		_, err := os.Lstat(filepath.Join(d.splitDirectory(), splittunnel.ActiveFilename))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			if err := d.openSplitJournalLocked(); err != nil {
				return err
			}
			state, err := d.splitJournal.Snapshot()
			if err != nil {
				return err
			}
			id = state.ID
		}
	}
	return irvioruntime.RecoverSplitResources(ctx, d.splitDirectory(), id)
}

func (d *desktopController) closeSplitStoresLocked() error {
	var result error
	if d.splitStore != nil {
		result = errors.Join(result, d.splitStore.Close())
		d.splitStore = nil
	}
	if d.splitJournal != nil {
		result = errors.Join(result, d.splitJournal.Close())
		d.splitJournal = nil
	}
	return result
}
