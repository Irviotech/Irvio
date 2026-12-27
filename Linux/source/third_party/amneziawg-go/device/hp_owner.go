// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"
	"golang.org/x/crypto/chacha20"
	"sync"
	"sync/atomic"
)

var ErrUpstreamHP = errors.New("invalid or conflicting upstream HP ownership")

// HeaderProtectionCipher never falls back after an upstream profile is retired.
func (peer *Peer) HeaderProtectionCipher(salt []byte) (*chacha20.Cipher, error) {
	if profile := peer.upstreamHP.Load(); profile != nil {
		if !profile.allows(peer) {
			return nil, ErrUpstreamHP
		}
		return chacha20.NewUnauthenticatedCipher(profile.key[:], salt)
	}
	return peer.device.HeaderProtectionCipher(salt)
}

type upstreamHPProfile struct {
	submit  sync.RWMutex
	key     HeaderCipherKey
	owner   *Peer
	retired atomic.Bool
}

func (*upstreamHPProfile) String() string   { return "upstream HP [redacted]" }
func (*upstreamHPProfile) GoString() string { return "upstream HP [redacted]" }

// Two owners allow old/staged AWG identities, but only one extra HP value.
type upstreamHPRegistry struct {
	sync.Mutex
	owners [2]*upstreamHPProfile
}

// ConfigureUpstreamHP binds a stopped peer before handshake or packet processing starts.
func (device *Device) ConfigureUpstreamHP(public NoisePublicKey, key HeaderCipherKey) error {
	if key.IsZero() {
		return ErrUpstreamHP
	}
	device.peers.Lock()
	defer device.peers.Unlock()
	peer := device.peers.keyMap[public]
	if peer == nil {
		return ErrUpstreamHP
	}
	peer.state.Lock()
	defer peer.state.Unlock()
	if peer.isRunning.Load() {
		return ErrUpstreamHP
	}
	return device.configureUpstreamHPLocked(peer, key)
}

// configureUpstreamHPLocked requires peers.Lock and an unpublished or state-locked stopped peer.
func (device *Device) configureUpstreamHPLocked(peer *Peer, key HeaderCipherKey) error {
	if key.IsZero() {
		return ErrUpstreamHP
	}
	device.headerProtection.RLock()
	defaultEnabled := !device.headerProtection.key.IsZero()
	device.headerProtection.RUnlock()
	if !defaultEnabled {
		return ErrUpstreamHP
	}
	device.upstreamHP.Lock()
	defer device.upstreamHP.Unlock()
	if current := peer.upstreamHP.Load(); current != nil {
		if current.key == key && !current.retired.Load() {
			return nil
		}
		return ErrUpstreamHP
	}
	free := -1
	for i, entry := range device.upstreamHP.owners {
		if entry == nil {
			free = i
			continue
		}
		if entry.key != key {
			return ErrUpstreamHP
		}
	}
	if free < 0 {
		return ErrUpstreamHP
	}
	entry := &upstreamHPProfile{key: key, owner: peer}
	device.upstreamHP.owners[free] = entry
	peer.upstreamHP.Store(entry)
	return nil
}

// retireUpstreamHP runs under peers.Lock; retained snapshots become unusable.
func (device *Device) retireUpstreamHP(peer *Peer) {
	device.upstreamHP.Lock()
	defer device.upstreamHP.Unlock()
	for i, entry := range device.upstreamHP.owners {
		if entry != nil && entry.owner == peer {
			entry.submit.Lock()
			entry.retired.Store(true)
			entry.submit.Unlock()
			device.upstreamHP.owners[i] = nil
		}
	}
}

// withHPSubmit serializes final transmission with retirement of this exact owner.
func (peer *Peer) withHPSubmit(send func() error) error {
	profile := peer.upstreamHP.Load()
	if profile == nil {
		return send()
	}
	profile.submit.RLock()
	defer profile.submit.RUnlock()
	if !profile.allows(peer) {
		return ErrUpstreamHP
	}
	return send()
}

func (profile *upstreamHPProfile) allows(peer *Peer) bool {
	return profile != nil && peer != nil && profile.owner == peer && !profile.retired.Load() && peer.upstreamHP.Load() == profile
}
