// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"fmt"
	"github.com/Irviodotnet/Irvio/internal/awg"
	"io"
)

// resolveProductionBSE chooses HP once per daemon configuration, not per peer or Connect.
func resolveProductionBSE(config ProductionConfig, random io.Reader) (ProductionConfig, error) {
	if config.BSE == nil {
		return config, nil
	}
	if _, err := (awg.Config{Obfuscation: config.Obfuscation, BSE: config.BSE}).BSETemplateHash(); err != nil {
		return ProductionConfig{}, err
	}
	if config.Obfuscation.HeaderProtection == (awg.HeaderProtectionKey{}) {
		if random == nil {
			return ProductionConfig{}, ErrInvalidConfig
		}
		if _, err := io.ReadFull(random, config.Obfuscation.HeaderProtection[:]); err != nil {
			return ProductionConfig{}, fmt.Errorf("generate BSE HP: %w", err)
		}
		if config.Obfuscation.HeaderProtection == (awg.HeaderProtectionKey{}) {
			return ProductionConfig{}, ErrInvalidConfig
		}
	}
	profile, err := awg.SnapshotBSE(config.Obfuscation, config.BSE)
	if err != nil {
		return ProductionConfig{}, err
	}
	config.BSE = profile
	return config, nil
}
