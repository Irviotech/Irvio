// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"encoding/binary"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type bseWireSample struct {
	packet   []byte
	at       time.Time
	path     string
	ipHeader int
}

func bseWireSendPath() string {
	var pcs [32]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, ".sendBSEExitFrames.") {
			return "exit"
		}
		if strings.Contains(frame.Function, ".prepareBSEFrameSlot.") {
			return "slot"
		}
		if !more {
			break
		}
	}
	return "ordinary"
}

type bseWireOrderBind struct {
	conn.Bind
	mu               sync.Mutex
	active, overflow bool
	bytes            int
	samples          []bseWireSample
}

func (b *bseWireOrderBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	at := time.Now()
	if err := b.Bind.Send(packets, endpoint); err != nil {
		return err
	}
	if b.active {
		path := bseWireSendPath()
		for _, packet := range packets {
			if len(b.samples) >= 4096 || b.bytes+len(packet) > 4*1024*1024 {
				b.overflow = true
				continue
			}
			ipHeader := 20
			if endpoint.DstIP().Is6() {
				ipHeader = 40
			}
			b.samples = append(b.samples, bseWireSample{append([]byte(nil), packet...), at, path, ipHeader})
			b.bytes += len(packet)
		}
	}
	return nil
}

func (b *bseWireOrderBind) start() { b.mu.Lock(); b.active = true; b.mu.Unlock() }

func (b *bseWireOrderBind) stop() { b.mu.Lock(); b.active = false; b.mu.Unlock() }

// inspect reconstructs costs independently of Packetizer metadata for this loopback fixture.
func (b *bseWireOrderBind) inspect(t *testing.T, receiver *Device, direction int) uint64 {
	t.Helper()
	b.mu.Lock()
	b.active = false
	samples := b.samples
	b.samples = nil
	overflow := b.overflow
	b.mu.Unlock()
	defer func() {
		for _, sample := range samples {
			clear(sample.packet)
		}
	}()
	if overflow {
		t.Fatal("wire capture bound exceeded")
	}
	reassembly, err := bse.NewReassembler(1024, 4*1024*1024, 65535)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]uint32, 0, 320)
	var paths []string
	var expense, totalCredit, outerTotal uint64
	var ipHeader int
	for _, sample := range samples {
		if ipHeader != 0 && ipHeader != sample.ipHeader {
			t.Fatal("address family changed during capture")
		}
		ipHeader = sample.ipHeader
		candidate, _, ok := receiver.receiveHPCandidate(sample.packet)
		if !ok || candidate.messageType != MessageTransportType {
			t.Fatal("unexpected non-transport packet in bounded wire study")
		}
		packet := candidate.apply(sample.packet)
		index := binary.LittleEndian.Uint32(packet[4:8])
		entry := receiver.indexTable.Lookup(index)
		if entry.keypair == nil {
			t.Fatal("wire key no longer retained")
		}
		var nonce [12]byte
		copy(nonce[4:], packet[8:16])
		plain, err := entry.keypair.receive.Open(nil, nonce[:], packet[16:], nil)
		if err != nil {
			t.Fatal("wire AEAD", err)
		}
		container, err := bse.Parse(plain)
		if err != nil {
			t.Fatal("wire BSE", err)
		}
		var credit uint64
		for _, record := range container.Records {
			var inner []byte
			if record.Type == bse.FullIP {
				inner = record.Body
				credit += uint64(len(inner) + ipHeader + 40)
			}
			if record.Type == bse.Fragment {
				if len(record.Body) < 12 {
					t.Fatal("short captured fragment")
				}
				offset := int(binary.BigEndian.Uint16(record.Body[8:10]))
				total := int(binary.BigEndian.Uint16(record.Body[10:12]))
				first := (total + 1) / 2
				if total == 0 || (offset != 0 && offset != first) {
					t.Fatal("unexpected fragment split")
				}
				base := uint64(total + ipHeader + 40)
				firstCredit := base * uint64(first) / uint64(total)
				if offset == 0 {
					credit += firstCredit
				} else {
					credit += base - firstCredit
				}
				inner, err = reassembly.Add(1, uint64(index), record.Body, sample.at)
				if err != nil {
					t.Fatal("wire reassembly", err)
				}
			}
			if len(inner) >= 24 {
				ids = append(ids, binary.BigEndian.Uint32(inner[20:24]))
				paths = append(paths, sample.path)
			}
		}
		outer := uint64(len(sample.packet) + ipHeader + 8)
		outerTotal += outer
		totalCredit += credit
		if outer > credit {
			expense += outer - credit
		}
		clear(plain)
	}
	highest, reordered := -1, 0
	highestPath := ""
	for i, id := range ids {
		if int(id) < highest {
			reordered++
			if reordered <= 8 {
				t.Logf("BSE_WIRE_INVERSION direction=%d earlier_id=%d earlier_path=%s later_id=%d later_path=%s", direction, highest, highestPath, id, paths[i])
			}
		} else {
			highest = int(id)
			highestPath = paths[i]
		}
	}
	if len(ids) != 320 {
		t.Fatal("incomplete wire stream", direction, len(ids))
	}
	if totalCredit != uint64(160*(120+ipHeader+40)+160*(280+ipHeader+40)) {
		t.Fatal("duplicated/missing useful credit", totalCredit)
	}
	t.Logf("BSE_WIRE_ORDER direction=%d useful_packets=%d completion_inversions=%d datagrams=%d", direction, len(ids), reordered, len(samples))
	t.Logf("BSE_WIRE_ACCOUNTING direction=%d ip_header=%d outer_bytes=%d unique_core_credit=%d defense_bytes=%d", direction, ipHeader, outerTotal, totalCredit, expense)
	return expense
}
