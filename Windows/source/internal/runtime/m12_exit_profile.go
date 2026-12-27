// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"bytes"
	"crypto/sha256"
	"github.com/Irviodotnet/Irvio/internal/awg"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
)

func (s *m12ExitServices) configureProfile(config awg.Config) error {
	final, err := config.ProfileHash()
	if err != nil {
		return err
	}
	var template [sha256.Size]byte
	var hp awg.HeaderProtectionKey
	if config.BSE != nil {
		template, err = config.BSETemplateHash()
		if err != nil {
			return err
		}
		hp = config.Obfuscation.HeaderProtection
	}
	s.profile, s.template, s.hp = final, template, hp
	return nil
}

// acceptsProfile fences wire mode before any lease or ICE allocation.
func (s *m12ExitServices) acceptsProfile(offer *irviov1.SessionOffer) bool {
	if offer == nil {
		return false
	}
	if s.template == ([sha256.Size]byte{}) {
		return offer.BseProfile == nil && bytes.Equal(offer.AwgProfileHash, s.profile[:])
	}
	return offer.BseProfile != nil && bytes.Equal(offer.AwgProfileHash, s.template[:]) && bytes.Equal(offer.BseProfile.TemplateHash, s.template[:])
}
