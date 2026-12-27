// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"encoding/binary"
	"errors"
	"sync"
)

var ErrPacketization = errors.New("BSE packetization not possible for this path or generation")

// Datagram is a prepared plaintext for exactly one peer and transport keypair.
type Datagram struct {
	Plaintext     []byte
	CoreCredit    uint64
	OuterBytes    uint64
	scheduled     *scheduledOriginals
	scheduledPart uint32
}

// Packetizer owns PacketIDs for one immutable peer/keypair generation.
type Packetizer struct {
	mu                                           sync.Mutex
	peer, generation                             uint64
	nextID                                       uint64
	exhausted                                    bool
	outerLimit, overhead, coreOverhead, maxInner int
}

func NewPacketizer(peer, generation uint64, outerLimit, maxInner, s4 int, ipv6 bool) (*Packetizer, error) {
	ipHeader := 20
	if ipv6 {
		ipHeader = 40
	}
	overhead := ipHeader + 8 + 16 + 16 + s4
	if peer == 0 || generation == 0 || s4 < 12 || s4 > 65535 || maxInner < 1 || maxInner > 65535 || outerLimit > 65535 || outerLimit < overhead+8+20 {
		return nil, ErrPacketization
	}
	return &Packetizer{peer: peer, generation: generation, outerLimit: outerLimit, overhead: overhead, coreOverhead: ipHeader + 40, maxInner: maxInner}, nil
}

// Plan never allocates a crypto nonce and never joins records from different keys.
func (p *Packetizer) Plan(peer, generation uint64, packets [][]byte) ([]Datagram, error) {
	if peer != p.peer || generation != p.generation || len(packets) > 64 {
		return nil, ErrPacketization
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	maxPlain := p.outerLimit - p.overhead
	for _, packet := range packets {
		if _, err := ValidateIP(packet, p.maxInner); err != nil {
			return nil, err
		}
		if len(packet)+8 > maxPlain && len(packet) > 2*(maxPlain-20) {
			return nil, ErrPacketization
		}
	}
	var out []Datagram
	var records []Record
	size := 4
	var credit uint64
	flush := func() error {
		if len(records) == 0 {
			return nil
		}
		plain, err := Encode(records, nil)
		if err != nil {
			return err
		}
		out = append(out, Datagram{Plaintext: plain, CoreCredit: credit, OuterBytes: uint64(p.overhead + len(plain)), scheduled: &scheduledOriginals{count: uint64(len(records)), expected: 1}, scheduledPart: 1})
		records = nil
		size = 4
		credit = 0
		return nil
	}
	for _, packet := range packets {
		baseCredit := uint64(len(packet) + p.coreOverhead)
		if len(packet)+8 <= maxPlain {
			if size+4+len(packet) > maxPlain || len(records) == MaxRecords {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			records = append(records, Record{FullIP, packet})
			size += 4 + len(packet)
			credit += baseCredit
			continue
		}
		if err := flush(); err != nil {
			return nil, err
		}
		if p.exhausted {
			return nil, ErrPacketization
		}
		id := p.nextID
		if id == ^uint64(0) {
			p.exhausted = true
		} else {
			p.nextID++
		}
		first := (len(packet) + 1) / 2
		firstCredit := baseCredit * uint64(first) / uint64(len(packet))
		completion := &scheduledOriginals{count: 1, expected: 3}
		for index, offset := range []int{0, first} {
			end := first
			partCredit := firstCredit
			if index == 1 {
				end = len(packet)
				partCredit = baseCredit - firstCredit
			}
			body := make([]byte, 12+end-offset)
			binary.BigEndian.PutUint64(body[:8], id)
			binary.BigEndian.PutUint16(body[8:10], uint16(offset))
			binary.BigEndian.PutUint16(body[10:12], uint16(len(packet)))
			copy(body[12:], packet[offset:end])
			plain, err := Encode([]Record{{Fragment, body}}, nil)
			if err != nil {
				return nil, err
			}
			out = append(out, Datagram{Plaintext: plain, CoreCredit: partCredit, OuterBytes: uint64(p.overhead + len(plain)), scheduled: completion, scheduledPart: 1 << index})
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// Dummy computes the empty-container size without assigning useful-IP credit.
func (p *Packetizer) Dummy() (Datagram, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	plain, err := Encode(nil, nil)
	if err != nil {
		return Datagram{}, err
	}
	return Datagram{Plaintext: plain, OuterBytes: uint64(p.overhead + len(plain))}, nil
}

// PadTo owns the final outer length without changing records, IDs or useful credit.
func (p *Packetizer) PadTo(frame Datagram, target uint64) (Datagram, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if frame.OuterBytes != uint64(p.overhead+len(frame.Plaintext)) || target < frame.OuterBytes || target > uint64(p.outerLimit) {
		return Datagram{}, ErrPacketization
	}
	if _, err := Parse(frame.Plaintext); err != nil {
		return Datagram{}, err
	}
	plain := make([]byte, int(target)-p.overhead)
	copy(plain, frame.Plaintext)
	return Datagram{Plaintext: plain, CoreCredit: frame.CoreCredit, OuterBytes: target, scheduled: frame.scheduled, scheduledPart: frame.scheduledPart}, nil
}

// Announcement is one bounded capability record with no useful-IP credit.
func (p *Packetizer) Announcement(c Capabilities) (Datagram, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !c.Valid() {
		return Datagram{}, ErrCaps
	}
	plain, err := Encode([]Record{{Type: RxCaps, Body: c.Bytes()}}, nil)
	if err != nil {
		return Datagram{}, err
	}
	if len(plain)+p.overhead > p.outerLimit {
		return Datagram{}, ErrPacketization
	}
	return Datagram{Plaintext: plain, OuterBytes: uint64(p.overhead + len(plain))}, nil
}

// SetPath preserves PacketIDs across PMTU/address-family changes within a keypair.
func (p *Packetizer) SetPath(outerLimit int, ipv6 bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	core := 60
	if ipv6 {
		core = 80
	}
	overhead := core + (p.overhead - p.coreOverhead)
	if outerLimit > 65535 || outerLimit < overhead+28 {
		return ErrPacketization
	}
	p.outerLimit = outerLimit
	p.overhead = overhead
	p.coreOverhead = core
	return nil
}
