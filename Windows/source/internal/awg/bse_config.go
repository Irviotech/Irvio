// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"crypto/sha256"
	"fmt"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// BSEConfig describes an explicit startup profile; its shared Domain must outlive Devices.
type BSEConfig = device.BSEConfig

// SnapshotBSE copies immutable settings without duplicating the shared egress budget.
func SnapshotBSE(obfuscation ObfuscationConfig, profile *BSEConfig) (*BSEConfig, error) {
	if profile == nil {
		return nil, nil
	}
	copy := *profile
	if _, err := (Config{Obfuscation: obfuscation, BSE: &copy}).ProfileHash(); err != nil {
		return nil, err
	}
	return &copy, nil
}

func (c Config) validateBSE() error {
	if c.BSE == nil {
		return nil
	}
	if c.Obfuscation.HeaderProtection.isZero() || c.BSE.Domain == nil || !c.BSE.LocalRX.Valid() {
		return fmt.Errorf("BSE requires HP, shared budget and local capabilities: %w", ErrInvalidConfig)
	}
	if err := c.BSE.ValidateLocal(int(c.Obfuscation.TransportPadding)); err != nil {
		return fmt.Errorf("BSE local path/scheduler configuration: %w", ErrInvalidConfig)
	}
	return nil
}

func (c Config) validateBSEEndpoint(endpoint SelectedEndpoint) error {
	if c.BSE != nil && endpoint.Address.Addr().Is6() != c.BSE.OuterIPv6 {
		return fmt.Errorf("BSE outer address family differs; rebuild transport: %w", ErrInvalidConfig)
	}
	return nil
}

// ProfileHash binds the required wire mode, not independent receive/path policies.
func (c Config) ProfileHash() ([sha256.Size]byte, error) {
	hash, err := ObfuscationProfileHash(c.Obfuscation)
	if err != nil {
		return hash, err
	}
	if c.BSE == nil {
		return hash, nil
	}
	if err := c.validateBSE(); err != nil {
		return [sha256.Size]byte{}, err
	}
	material := append([]byte("irvio/awg-profile/bse2/required\x00"), hash[:]...)
	return sha256.Sum256(material), nil
}
