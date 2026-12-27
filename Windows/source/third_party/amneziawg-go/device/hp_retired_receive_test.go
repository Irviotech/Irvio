// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/chacha20"
)

func TestHPRetiredReceiveIndex(t *testing.T) {
	for _, sameHP := range []bool{false, true} {
		name := "distinct"
		if sameHP {
			name = "same-as-default"
		}
		t.Run(name, func(t *testing.T) {
			d := &Device{}
			d.indexTable.Init()
			d.headerProtection.key = HeaderCipherKey{1}
			hp := HeaderCipherKey{2}
			if sameHP {
				hp = d.headerProtection.key
			}
			old, staged, down := &Peer{device: d}, &Peer{device: d}, &Peer{device: d}
			for _, p := range []*Peer{old, staged} {
				if err := d.configureUpstreamHPLocked(p, hp); err != nil {
					t.Fatal(err)
				}
			}
			d.peers.Lock()
			d.retireUpstreamHP(old)
			d.peers.Unlock()
			for i, target := range []*AtomicUintRange{&d.headers.transport, &d.headers.cookie} {
				var header UintRange
				header.FromUint32(uint32(404+i), uint32(404+i))
				target.Store(header)
			}
			d.paddings.transport.Store(12)
			d.paddings.cookie.Store(12)
			for kind, size := range []int{64, MessageCookieReplySize} {
				for _, p := range []*Peer{old, staged, down} {
					key := hp
					if p == down {
						key = d.headerProtection.key
					}
					packet := bytes.Repeat([]byte{7}, 12+size)
					binary.LittleEndian.PutUint32(packet[12:], uint32(404+kind))
					binary.LittleEndian.PutUint32(packet[16:], 123)
					headerSize := MessageTransportHeaderSize
					if kind == 1 {
						headerSize = MessageCookieReplySize
					}
					cipher, err := chacha20.NewUnauthenticatedCipher(key[:], packet[:12])
					if err != nil {
						t.Fatal(err)
					}
					cipher.XORKeyStream(packet[12:12+headerSize], packet[12:12+headerSize])
					d.indexTable.table[123] = IndexTableEntry{peer: p, keypair: &Keypair{}}
					original := bytes.Clone(packet)
					_, _, accepted := d.receiveHPCandidate(packet)
					if accepted != (p != old) {
						t.Fatalf("kind=%d old=%v accepted=%v", kind, p == old, accepted)
					}
					if !bytes.Equal(original, packet) {
						t.Fatal("candidate inspection mutated packet")
					}
				}
			}
		})
	}
}
