// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package sessionestablish

import (
	"bytes"
	"github.com/Irviodotnet/Irvio/internal/bseprofile"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"github.com/libp2p/go-libp2p/core/peer"
	"time"
)

func sessionBSEBinding(offer Verified, exit DescriptorBinding, grant *irviov1.TunnelLease, final []byte, now time.Time) ([32]byte, error) {
	if offer.Payload == nil || offer.Payload.GetOffer() == nil || offer.Payload.GetOffer().BseProfile == nil || grant == nil ||
		len(grant.LeaseId) != 16 || grant.Generation == 0 || grant.ValidUntilUnix <= now.Unix() || !nonzeroBSEWord(final) ||
		!bytes.Equal(grant.ClientPeerId, offer.Payload.SenderPeerId) || !bytes.Equal(grant.ExitPeerId, offer.Payload.RecipientPeerId) {
		return [32]byte{}, ErrInvalid
	}
	message := offer.Payload.GetOffer()
	client, err := BindingFromSignedAnnouncement(message.ClientSignedAnnouncement, offer.Signer, now)
	if err != nil || client.AWGKeyEpoch != message.ClientAwgKeyEpoch || exit.AWGKeyEpoch != message.ExitAwgKeyEpoch {
		return [32]byte{}, ErrConflict
	}
	b := bseprofile.Binding{OfferHash: offer.Hash, ClientPeer: offer.Signer, ClientAWG: client.AWGPublicKey, ExitAWG: exit.AWGPublicKey,
		ClientKeyEpoch: client.AWGKeyEpoch, ExitKeyEpoch: exit.AWGKeyEpoch, LeaseGeneration: grant.Generation}
	b.ExitPeer = peer.ID(offer.Payload.RecipientPeerId)
	copy(b.LeaseID[:], grant.LeaseId)
	copy(b.TemplateHash[:], message.BseProfile.TemplateHash)
	copy(b.ResolvedHash[:], final)
	return b.Digest()
}
