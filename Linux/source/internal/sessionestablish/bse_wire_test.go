// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package sessionestablish

import (
	"bytes"
	"testing"
	"time"

	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"google.golang.org/protobuf/proto"
)

func TestBSEWireSignedFields(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	key, sender := transcriptIdentity(t)
	_, recipient := transcriptIdentity(t)
	for _, answer := range []bool{false, true} {
		payload := preparePayload(sender, recipient, now, 1)
		payload.PredecessorHash = bytes.Repeat([]byte{1}, 32)
		if answer {
			payload.Kind = irviov1.SessionEstablishKind_SESSION_ESTABLISH_KIND_ANSWER
			payload.Body = &irviov1.SessionEstablishPayload_Answer{Answer: &irviov1.SessionAnswer{
				OfferHash: bytes.Clone(payload.PredecessorHash), IceAnswer: &irviov1.IceAnswer{}, ProvisionalGrant: &irviov1.TunnelLease{},
				ExitControlAddresses: [][]byte{{10, 0, 0, 1}}, ExitControlPort: 4000, AwgProfileHash: bytes.Repeat([]byte{2}, 32), ActivationDeadlineUnix: now.Add(time.Minute).Unix(),
				BseProfile: &irviov1.BSEProfileAnswer{TemplateHash: bytes.Repeat([]byte{3}, 32), EncryptedHp: bytes.Repeat([]byte{4}, bseHPEnvelopeSize)},
			}}
		} else {
			payload.Kind = irviov1.SessionEstablishKind_SESSION_ESTABLISH_KIND_OFFER
			payload.Body = &irviov1.SessionEstablishPayload_Offer{Offer: &irviov1.SessionOffer{
				ReadyHash: bytes.Clone(payload.PredecessorHash), ExitChallenge: bytes.Repeat([]byte{2}, 32), ClientAwgKeyEpoch: 1, ExitAwgKeyEpoch: 2,
				AwgProfileHash: bytes.Repeat([]byte{3}, 32), RequestIpv4: true, ClientSignedAnnouncement: []byte("descriptor"),
				IceOffer:   &irviov1.IceOffer{Description: &irviov1.IceDescription{Candidates: []*irviov1.IceCandidate{{}}}},
				BseProfile: &irviov1.BSEProfileOffer{TemplateHash: bytes.Repeat([]byte{3}, 32), EphemeralPublicKey: bytes.Repeat([]byte{4}, 32)},
			}}
		}
		wire, err := Seal(key, payload, now, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		verified, err := Verify(wire, sender, recipient, now, DefaultPolicy())
		if err != nil || !proto.Equal(verified.Payload, payload) {
			t.Fatal("roundtrip", err)
		}
		signed := new(irviov1.SignedSessionEstablish)
		if err := proto.Unmarshal(wire, signed); err != nil {
			t.Fatal(err)
		}
		ceilingChange := proto.Clone(payload).(*irviov1.SessionEstablishPayload)
		if answer {
			ceilingChange.GetAnswer().BseProfile.ReceiveOuterMtu = 1200
		} else {
			ceilingChange.GetOffer().BseProfile.ReceiveOuterMtu = 1200
		}
		signed.Payload, err = proto.MarshalOptions{Deterministic: true}.Marshal(ceilingChange)
		if err != nil {
			t.Fatal(err)
		}
		changedCeiling, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(changedCeiling, sender, recipient, now, DefaultPolicy()); err == nil {
			t.Fatal("unsigned ceiling accepted")
		}
		for _, mtu := range []uint32{1200, 65535, 65536} {
			if answer {
				ceilingChange.GetAnswer().BseProfile.ReceiveOuterMtu = mtu
			} else {
				ceilingChange.GetOffer().BseProfile.ReceiveOuterMtu = mtu
			}
			sealed, err := Seal(key, ceilingChange, now, DefaultPolicy())
			if mtu > 65535 {
				if err == nil {
					t.Fatal("oversized ceiling signed")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := Verify(sealed, sender, recipient, now, DefaultPolicy())
			if err != nil || !proto.Equal(got.Payload, ceilingChange) {
				t.Fatal("signed ceiling roundtrip", err)
			}
		}
		if answer {
			payload.GetAnswer().BseProfile.EncryptedHp[40] ^= 1
		} else {
			payload.GetOffer().BseProfile.EphemeralPublicKey[0] ^= 1
		}
		signed.Payload, err = proto.MarshalOptions{Deterministic: true}.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		changed, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(changed, sender, recipient, now, DefaultPolicy()); err == nil {
			t.Fatal("unsigned BSE mutation accepted")
		}
		if answer {
			payload.GetAnswer().BseProfile.EncryptedHp = nil
		} else {
			payload.GetOffer().BseProfile.TemplateHash = nil
		}
		if _, err := Seal(key, payload, now, DefaultPolicy()); err == nil {
			t.Fatal("malformed BSE signed")
		}
		if answer {
			payload.GetAnswer().BseProfile = nil
		} else {
			payload.GetOffer().BseProfile = nil
		}
		if _, err := Seal(key, payload, now, DefaultPolicy()); err != nil {
			t.Fatal("legacy rejected", err)
		}
	}
}

func TestBSEWireBounds(t *testing.T) {
	for _, size := range []int{0, 1, 31, 32, 33, 91, 92, 93, 4096} {
		offer := &irviov1.SessionOffer{AwgProfileHash: bytes.Repeat([]byte{1}, 32), BseProfile: &irviov1.BSEProfileOffer{TemplateHash: bytes.Repeat([]byte{1}, 32), EphemeralPublicKey: bytes.Repeat([]byte{2}, size)}}
		if validBSEOffer(offer) != (size == 32) {
			t.Fatalf("offer size %d", size)
		}
		answer := &irviov1.SessionAnswer{AwgProfileHash: bytes.Repeat([]byte{1}, 32), BseProfile: &irviov1.BSEProfileAnswer{TemplateHash: bytes.Repeat([]byte{2}, 32), EncryptedHp: bytes.Repeat([]byte{3}, size)}}
		if validBSEAnswer(answer) != (size == bseHPEnvelopeSize) {
			t.Fatalf("answer size %d", size)
		}
	}
	offer := &irviov1.SessionOffer{AwgProfileHash: bytes.Repeat([]byte{1}, 32), BseProfile: &irviov1.BSEProfileOffer{TemplateHash: bytes.Repeat([]byte{2}, 32), EphemeralPublicKey: bytes.Repeat([]byte{3}, 32)}}
	if validBSEOffer(offer) {
		t.Fatal("mismatched template accepted")
	}
	offer.BseProfile.TemplateHash = bytes.Clone(offer.AwgProfileHash)
	offer.BseProfile.EphemeralPublicKey = make([]byte, 32)
	if validBSEOffer(offer) {
		t.Fatal("zero public key accepted")
	}
}
