// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"encoding/binary"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"golang.org/x/crypto/chacha20poly1305"
	"testing"
)

func TestHPOutboundProfiles(t *testing.T) {
	d := &Device{log: NewLogger(LogLevelSilent, "")}
	d.indexTable.Init()
	d.headerProtection.key = HeaderCipherKey{1}
	d.paddings.transport.Store(12)
	var header UintRange
	header.FromUint32(404, 404)
	d.headers.transport.Store(header)
	up, down := &Peer{device: d}, &Peer{device: d}
	profile := &upstreamHPProfile{key: HeaderCipherKey{2}, owner: up}
	up.upstreamHP.Store(profile)
	d.upstreamHP.owners[0] = profile
	aead, err := chacha20poly1305.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	key := &Keypair{send: aead, remoteIndex: 123, bseCaps: &bse.KeyCapabilities{}}
	for i, p := range []*Peer{up, down} {
		buffer := new([MaxMessageSize]byte)
		plain := []byte("bounded test payload")
		copy(buffer[28:], plain)
		elem := &QueueOutboundElement{peer: p, keypair: key, buffer: buffer, padding: 12, packet: buffer[28 : 28+len(plain)], nonce: uint64(i + 1)}
		var nonce [chacha20poly1305.NonceSize]byte
		d.encryptOutboundElement(elem, &nonce)
		if elem.packet == nil {
			t.Fatal("encryption failed")
		}
		d.indexTable.table[123] = IndexTableEntry{peer: p, keypair: key}
		original := bytes.Clone(elem.packet)
		_, selected, ok := d.receiveHPCandidate(elem.packet)
		if !ok || !d.allowsHP(selected, p) || !bytes.Equal(original, elem.packet) {
			t.Fatal("receive profile selection")
		}
		wrong := down
		if p == down {
			wrong = up
		}
		d.indexTable.table[123] = IndexTableEntry{peer: wrong, keypair: key}
		if _, _, ok := d.receiveHPCandidate(elem.packet); ok {
			t.Fatal("cross-profile index accepted")
		}
		hp := d.headerProtection.key
		if p == up {
			hp = profile.key
		}
		candidate, ok := d.inspectHP(elem.packet, hp)
		if !ok {
			t.Fatal("wrong outgoing HP")
		}
		decoded := candidate.apply(bytes.Clone(elem.packet))
		if binary.LittleEndian.Uint32(decoded[4:8]) != 123 {
			t.Fatal("receiver index corrupted")
		}
		got, err := aead.Open(nil, nonce[:], decoded[16:], nil)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatal("AEAD payload changed", err)
		}
	}
	profile.retired.Store(true)
	buffer := new([MaxMessageSize]byte)
	elem := &QueueOutboundElement{peer: up, keypair: key, buffer: buffer, padding: 12, packet: buffer[28:29], nonce: 3}
	var nonce [chacha20poly1305.NonceSize]byte
	d.encryptOutboundElement(elem, &nonce)
	if elem.packet != nil {
		t.Fatal("retired queue element encrypted for transmission")
	}
	if _, err := up.HeaderProtectionCipher(make([]byte, 12)); err != ErrUpstreamHP {
		t.Fatal("retired profile fell back", err)
	}
	if _, err := down.HeaderProtectionCipher(make([]byte, 12)); err != nil {
		t.Fatal("downstream affected", err)
	}
	other := &Peer{device: d}
	other.upstreamHP.Store(profile)
	profile.retired.Store(false)
	if _, err := other.HeaderProtectionCipher(make([]byte, 12)); err != ErrUpstreamHP {
		t.Fatal("wrong owner accepted")
	}
}
