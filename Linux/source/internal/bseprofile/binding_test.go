// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bseprofile

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
)

func fixtureBinding() Binding {
	return Binding{
		OfferHash: [32]byte{1}, ClientPeer: peer.ID(string(append([]byte{0x12, 32}, bytes.Repeat([]byte{2}, 32)...))),
		ExitPeer:  peer.ID(string(append([]byte{0x12, 32}, bytes.Repeat([]byte{3}, 32)...))),
		ClientAWG: [32]byte{4}, ExitAWG: [32]byte{5}, ClientKeyEpoch: 6, ExitKeyEpoch: 7,
		LeaseID: [16]byte{8}, LeaseGeneration: 9, TemplateHash: [32]byte{10}, ResolvedHash: [32]byte{11},
	}
}

func TestBindingEncoding(t *testing.T) {
	b := fixtureBinding()
	got, err := b.Digest()
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	wire.WriteString("irvio/bse-profile-binding/v1\x00")
	wire.Write(b.OfferHash[:])
	for _, id := range []peer.ID{b.ClientPeer, b.ExitPeer} {
		binary.Write(&wire, binary.BigEndian, uint16(len(id)))
		wire.WriteString(string(id))
	}
	wire.Write(b.ClientAWG[:])
	wire.Write(b.ExitAWG[:])
	binary.Write(&wire, binary.BigEndian, b.ClientKeyEpoch)
	binary.Write(&wire, binary.BigEndian, b.ExitKeyEpoch)
	wire.Write(b.LeaseID[:])
	binary.Write(&wire, binary.BigEndian, b.LeaseGeneration)
	wire.Write(b.TemplateHash[:])
	wire.Write(b.ResolvedHash[:])
	if got != sha256.Sum256(wire.Bytes()) {
		t.Fatal("canonical encoding mismatch")
	}
	a, err := NewAttempt()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := Seal(a.PublicKey(), got, []byte("test profile"))
	if err != nil {
		t.Fatal(err)
	}
	changes := []func(*Binding){
		func(b *Binding) { b.OfferHash[0]++ }, func(b *Binding) { b.ClientPeer, b.ExitPeer = b.ExitPeer, b.ClientPeer },
		func(b *Binding) { b.ClientAWG[0]++ }, func(b *Binding) { b.ExitAWG[0]++ },
		func(b *Binding) { b.ClientKeyEpoch++ }, func(b *Binding) { b.ExitKeyEpoch++ },
		func(b *Binding) { b.LeaseID[0]++ }, func(b *Binding) { b.LeaseGeneration++ },
		func(b *Binding) { b.TemplateHash[0]++ }, func(b *Binding) { b.ResolvedHash[0]++ },
	}
	for i, change := range changes {
		changed := b
		change(&changed)
		digest, err := changed.Digest()
		if err != nil || digest == got {
			t.Fatalf("binding mutation %d: %v", i, err)
		}
		if _, err := a.Open(digest, envelope); err == nil {
			t.Fatalf("cross binding accepted %d", i)
		}
	}
}

func TestBindingRejectsMissingFacts(t *testing.T) {
	changes := []func(*Binding){
		func(b *Binding) { b.OfferHash = [32]byte{} }, func(b *Binding) { b.ClientPeer = "" }, func(b *Binding) { b.ExitPeer = "bad" },
		func(b *Binding) { b.ExitPeer = b.ClientPeer }, func(b *Binding) { b.ClientAWG = [32]byte{} }, func(b *Binding) { b.ExitAWG = [32]byte{} },
		func(b *Binding) { b.ClientKeyEpoch = 0 }, func(b *Binding) { b.ExitKeyEpoch = 0 }, func(b *Binding) { b.LeaseID = [16]byte{} },
		func(b *Binding) { b.LeaseGeneration = 0 }, func(b *Binding) { b.TemplateHash = [32]byte{} }, func(b *Binding) { b.ResolvedHash = [32]byte{} },
	}
	for i, change := range changes {
		b := fixtureBinding()
		change(&b)
		if _, err := b.Digest(); err == nil {
			t.Fatalf("invalid binding %d", i)
		}
	}
}
