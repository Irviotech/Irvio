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

func sessionOfferProfile(local awg.Config) (profile, template [sha256.Size]byte, err error) {
	if local.BSE == nil {
		profile, err = local.ProfileHash()
		return
	}
	template, err = local.BSETemplateHash()
	return template, template, err
}

// sessionAnswerProfile runs only after signed-answer and encrypted-HP verification.
func sessionAnswerProfile(local awg.Config, answer *irviov1.SessionAnswer, hp awg.HeaderProtectionKey) (sessionBSEProfile, error) {
	var p sessionBSEProfile
	if answer == nil {
		return p, ErrInvalidConfig
	}
	if local.BSE == nil {
		hash, err := local.ProfileHash()
		if err != nil || answer.BseProfile != nil || hp != (awg.HeaderProtectionKey{}) || !bytes.Equal(answer.AwgProfileHash, hash[:]) {
			return p, ErrInvalidConfig
		}
		return p, nil
	}
	if answer.BseProfile == nil || answer.BseProfile.ReceiveOuterMtu == 0 || answer.BseProfile.ReceiveOuterMtu > 65535 || len(answer.BseProfile.TemplateHash) != 32 || len(answer.AwgProfileHash) != 32 {
		return p, ErrInvalidConfig
	}
	p.HP = hp
	p.RemoteOuterMTU = int(answer.BseProfile.ReceiveOuterMtu)
	copy(p.Template[:], answer.BseProfile.TemplateHash)
	copy(p.Resolved[:], answer.AwgProfileHash)
	if _, err := p.resolve(local); err != nil {
		return sessionBSEProfile{}, err
	}
	return p, nil
}
