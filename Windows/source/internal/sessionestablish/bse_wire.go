// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package sessionestablish

import (
	"bytes"

	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
)

// BSE delivery carries only HP; wire settings are fixed by the authenticated template.
const bseHPEnvelopeSize = 32 + 12 + 32 + 16

func nonzeroBSEWord(value []byte) bool {
	return len(value) == 32 && !bytes.Equal(value, make([]byte, 32))
}

func validBSEOffer(offer *irviov1.SessionOffer) bool {
	if offer.BseProfile == nil {
		return true
	}
	bse := offer.BseProfile
	return bse.ReceiveOuterMtu <= 65535 && nonzeroBSEWord(bse.EphemeralPublicKey) && nonzeroBSEWord(bse.TemplateHash) && bytes.Equal(offer.AwgProfileHash, bse.TemplateHash)
}

func validBSEAnswer(answer *irviov1.SessionAnswer) bool {
	if answer.BseProfile == nil {
		return true
	}
	bse := answer.BseProfile
	return bse.ReceiveOuterMtu <= 65535 && nonzeroBSEWord(bse.TemplateHash) && len(bse.EncryptedHp) == bseHPEnvelopeSize && nonzeroBSEWord(bse.EncryptedHp[:32]) && nonzeroBSEWord(answer.AwgProfileHash)
}
