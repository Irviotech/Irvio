// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import "crypto/sha256"

// BSETemplateHash excludes only HP material; the sentinel is never installed on a Device.
func (c Config) BSETemplateHash() ([sha256.Size]byte, error) {
	if c.BSE == nil {
		return [sha256.Size]byte{}, ErrInvalidConfig
	}
	c.Obfuscation.HeaderProtection = HeaderProtectionKey{1}
	hash, err := c.ProfileHash()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append([]byte("irvio/awg-profile/bse2/template/v1\x00"), hash[:]...)), nil
}

// ResolveBSEProfile returns a session-local configuration after authenticated delivery.
func (c Config) ResolveBSEProfile(hp HeaderProtectionKey, template, resolved [sha256.Size]byte) (Config, error) {
	if hp.isZero() {
		return Config{}, ErrInvalidConfig
	}
	actual, err := c.BSETemplateHash()
	if err != nil || actual != template {
		return Config{}, ErrInvalidConfig
	}
	c.Obfuscation.HeaderProtection = hp
	c.BSE, err = SnapshotBSE(c.Obfuscation, c.BSE)
	if err != nil {
		return Config{}, err
	}
	actual, err = c.ProfileHash()
	if err != nil || actual != resolved {
		return Config{}, ErrInvalidConfig
	}
	return c, nil
}
