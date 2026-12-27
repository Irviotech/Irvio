// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bseprofile

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/libp2p/go-libp2p/core/peer"
)

// Binding contains authenticated session facts, not claims accepted from an unsigned envelope.
type Binding struct {
	OfferHash       [32]byte
	ClientPeer      peer.ID
	ExitPeer        peer.ID
	ClientAWG       [32]byte
	ExitAWG         [32]byte
	ClientKeyEpoch  uint64
	ExitKeyEpoch    uint64
	LeaseID         [16]byte
	LeaseGeneration uint64
	TemplateHash    [32]byte
	ResolvedHash    [32]byte
}

// Digest binds the initial provisional lease; renewal does not change the installed profile.
func (b Binding) Digest() ([32]byte, error) {
	if b.OfferHash == ([32]byte{}) || b.ClientAWG == ([32]byte{}) || b.ExitAWG == ([32]byte{}) ||
		b.ClientKeyEpoch == 0 || b.ExitKeyEpoch == 0 || b.LeaseID == ([16]byte{}) || b.LeaseGeneration == 0 ||
		b.TemplateHash == ([32]byte{}) || b.ResolvedHash == ([32]byte{}) || b.ClientPeer == b.ExitPeer {
		return [32]byte{}, ErrEnvelope
	}
	for _, id := range []peer.ID{b.ClientPeer, b.ExitPeer} {
		if len(id) == 0 || len(id) > 128 {
			return [32]byte{}, ErrEnvelope
		}
		if _, err := peer.IDFromBytes([]byte(id)); err != nil {
			return [32]byte{}, ErrEnvelope
		}
	}
	encoded := []byte("irvio/bse-profile-binding/v1\x00")
	encoded = append(encoded, b.OfferHash[:]...)
	for _, id := range []peer.ID{b.ClientPeer, b.ExitPeer} {
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(id)))
		encoded = append(encoded, []byte(id)...)
	}
	encoded = append(encoded, b.ClientAWG[:]...)
	encoded = append(encoded, b.ExitAWG[:]...)
	encoded = binary.BigEndian.AppendUint64(encoded, b.ClientKeyEpoch)
	encoded = binary.BigEndian.AppendUint64(encoded, b.ExitKeyEpoch)
	encoded = append(encoded, b.LeaseID[:]...)
	encoded = binary.BigEndian.AppendUint64(encoded, b.LeaseGeneration)
	encoded = append(encoded, b.TemplateHash[:]...)
	encoded = append(encoded, b.ResolvedHash[:]...)
	return sha256.Sum256(encoded), nil
}
