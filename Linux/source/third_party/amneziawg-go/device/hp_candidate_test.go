// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"encoding/binary"
	"golang.org/x/crypto/chacha20"
	"testing"
)

func TestHPCandidateNonMutating(t *testing.T) {
	d := new(Device)
	var header UintRange
	for i, target := range []*AtomicUintRange{&d.headers.init, &d.headers.response, &d.headers.cookie, &d.headers.transport} {
		header.FromUint32(uint32(101+i), uint32(101+i))
		target.Store(header)
	}
	d.paddings.init.Store(12)
	d.paddings.response.Store(12)
	d.paddings.cookie.Store(12)
	d.paddings.transport.Store(12)
	for _, protected := range []bool{false, true} {
		for i, size := range []int{MessageInitiationSize, MessageResponseSize, MessageCookieReplySize, 64} {
			key := HeaderCipherKey{}
			if protected {
				key[0] = 19
			}
			plain := bytes.Repeat([]byte{42}, size)
			binary.LittleEndian.PutUint32(plain, uint32(101+i))
			packet := append(bytes.Repeat([]byte{7}, 12), plain...)
			headerSize := size
			if i == 3 {
				headerSize = MessageTransportHeaderSize
			}
			if protected {
				cipher, err := chacha20.NewUnauthenticatedCipher(key[:], packet[:12])
				if err != nil {
					t.Fatal(err)
				}
				cipher.XORKeyStream(packet[12:12+headerSize], packet[12:12+headerSize])
			}
			original := bytes.Clone(packet)
			candidate, ok := d.inspectHP(packet, key)
			if !ok || candidate.messageType != uint32(i+1) {
				t.Fatalf("classification %d protected=%v", i, protected)
			}
			if !bytes.Equal(packet, original) {
				t.Fatal("inspection mutated wire")
			}
			wrong := HeaderCipherKey{99}
			_, _ = d.inspectHP(packet, wrong)
			if !bytes.Equal(packet, original) {
				t.Fatal("wrong trial mutated wire")
			}
			if got := candidate.apply(packet); !bytes.Equal(got, plain) {
				t.Fatal("decode changed payload")
			}
			for n := 0; n < len(original); n++ {
				fragment := bytes.Clone(original[:n])
				before := bytes.Clone(fragment)
				_, _ = d.inspectHP(fragment, key)
				if !bytes.Equal(fragment, before) {
					t.Fatal("short trial mutated wire")
				}
			}
		}
	}
}
