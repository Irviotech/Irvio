// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"bytes"
	"testing"
	"time"
)

func FuzzReassemblyLifecycle(f *testing.F) {
	f.Add([]byte{0, 0, 1, 1, 0, 1})
	f.Add([]byte{0, 0, 1, 0, 4, 1, 1, 0, 1, 2, 4, 1, 1, 4, 1})
	f.Add([]byte{0, 0, 1, 3, 0, 250, 1, 0, 1})
	f.Fuzz(func(t *testing.T, commands []byte) {
		if len(commands) > 1536 {
			commands = commands[:1536]
		}
		r, err := NewReassembler(8, 240, 1500)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1, 0)
		for i := 0; i+2 < len(commands); i += 3 {
			action, selector, id := commands[i]%4, commands[i+1], commands[i+2]
			peer, generation := uint64(selector%4)+1, uint64((selector/4)%4)+1
			switch action {
			case 0, 1:
				ip := testIP()
				copy(ip[12:16], []byte{10, byte(peer), byte(generation), id})
				copy(ip[28:32], []byte{10, byte(peer), byte(generation), id})
				offset := int(action) * 20
				body := part(uint64(id), offset, len(ip), ip[offset:offset+20])
				packet, err := r.Add(peer, generation, body, now)
				clear(body)
				if packet != nil && (err != nil || !bytes.Equal(packet, ip)) {
					t.Fatal("mixed generation/peer or corrupted retained fragment", err)
				}
			case 2:
				r.DropGeneration(peer, generation)
				for k := range r.parts {
					if k.Peer == peer && k.Generation == generation {
						t.Fatal("retired generation retained")
					}
				}
			case 3:
				now = now.Add(time.Duration(id) * time.Millisecond)
				r.Sweep(now)
			}
			objects, retained := r.Usage()
			actualBytes := 0
			actualPeers := make(map[uint64]usage)
			for k, p := range r.parts {
				if !now.Before(p.expires) {
					t.Fatal("stale fragment retained")
				}
				actualBytes += len(p.data)
				u := actualPeers[k.Peer]
				u.objects++
				u.bytes += len(p.data)
				actualPeers[k.Peer] = u
			}
			if objects != len(r.parts) || objects > 8 || retained != actualBytes || retained > 240 || len(actualPeers) != len(r.peers) {
				t.Fatal("inconsistent global accounting", objects, retained, actualBytes)
			}
			for peer, expected := range actualPeers {
				if r.peers[peer] != expected {
					t.Fatal("inconsistent per-peer accounting")
				}
			}
		}
		r.Sweep(now.Add(time.Second))
		if n, b := r.Usage(); n != 0 || b != 0 || len(r.peers) != 0 {
			t.Fatal("final cleanup residue", n, b)
		}
	})
}
