// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

var (
	ErrFragment        = errors.New("invalid BSE fragment")
	ErrReassemblyLimit = errors.New("BSE reassembly limit")
)

// FragmentKey uses adapter-assigned non-reusable peer and keypair generations.
type FragmentKey struct{ Peer, Generation, Packet uint64 }
type fragmentPart struct {
	offset, total int
	data          []byte
	expires       time.Time
}
type usage struct{ objects, bytes int }

// Reassembler shares limits across every peer and keypair of one Device.
type Reassembler struct {
	expired, generationDropped     uint64
	mu                             sync.Mutex
	parts                          map[FragmentKey]fragmentPart
	peers                          map[uint64]usage
	bytes                          int
	maxObjects, maxBytes, maxInner int
}

func NewReassembler(maxObjects, maxBytes, maxInner int) (*Reassembler, error) {
	if maxObjects < 1 || maxBytes < 1 || maxInner < 1 || maxInner > 65535 {
		return nil, ErrReassemblyLimit
	}
	return &Reassembler{parts: make(map[FragmentKey]fragmentPart), peers: make(map[uint64]usage), maxObjects: maxObjects, maxBytes: maxBytes, maxInner: maxInner}, nil
}

func (r *Reassembler) remove(key FragmentKey) {
	p, ok := r.parts[key]
	if !ok {
		return
	}
	u := r.peers[key.Peer]
	u.objects--
	u.bytes -= len(p.data)
	r.bytes -= len(p.data)
	if u.objects == 0 {
		delete(r.peers, key.Peer)
	} else {
		r.peers[key.Peer] = u
	}
	delete(r.parts, key)
}

func (r *Reassembler) expire(now time.Time) {
	for k, p := range r.parts {
		if !now.Before(p.expires) {
			r.expired++
			r.remove(k)
		}
	}
}

// Sweep must also run on the adapter's timer when no packets arrive.
func (r *Reassembler) Sweep(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire(now)
}

func (r *Reassembler) DropGeneration(peer, generation uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.parts {
		if k.Peer == peer && k.Generation == generation {
			r.generationDropped++
			r.remove(k)
		}
	}
}

// Add runs only after full envelope validation, AEAD/replay and key admission.
func (r *Reassembler) Add(peer, generation uint64, body []byte, now time.Time) ([]byte, error) {
	if peer == 0 || generation == 0 || len(body) <= 12 {
		return nil, ErrFragment
	}
	k := FragmentKey{peer, generation, binary.BigEndian.Uint64(body[:8])}
	offset := int(binary.BigEndian.Uint16(body[8:10]))
	total := int(binary.BigEndian.Uint16(body[10:12]))
	data := body[12:]
	if total < 1 || total > r.maxInner || offset > total || len(data) > total-offset {
		return nil, ErrFragment
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire(now)
	p, exists := r.parts[k]
	if exists {
		if p.total == total && p.offset == offset && bytes.Equal(p.data, data) {
			return nil, nil
		}
		defer r.remove(k)
		if p.total != total {
			return nil, ErrFragment
		}
		firstOffset, first, secondOffset, second := p.offset, p.data, offset, data
		if offset < p.offset {
			firstOffset, first, secondOffset, second = offset, data, p.offset, p.data
		}
		if firstOffset != 0 || secondOffset != len(first) || len(first)+len(second) != total {
			return nil, ErrFragment
		}
		// The temporary output allocation is admitted in addition to retained data.
		if r.bytes+total > r.maxBytes || r.peers[peer].bytes+total > 256*1024 {
			return nil, ErrReassemblyLimit
		}
		packet := make([]byte, total)
		copy(packet, first)
		copy(packet[len(first):], second)
		if _, err := ValidateIP(packet, r.maxInner); err != nil {
			return nil, err
		}
		return packet, nil
	}
	u := r.peers[peer]
	if len(r.parts) >= r.maxObjects || u.objects >= 64 || r.bytes+len(data) > r.maxBytes || u.bytes+len(data) > 256*1024 {
		return nil, ErrReassemblyLimit
	}
	// One fragment must leave room for a nonempty second fragment.
	if len(data) == total {
		return nil, ErrFragment
	}
	r.parts[k] = fragmentPart{offset, total, append([]byte(nil), data...), now.Add(250 * time.Millisecond)}
	u.objects++
	u.bytes += len(data)
	r.peers[peer] = u
	r.bytes += len(data)
	return nil, nil
}

func (r *Reassembler) Usage() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.parts), r.bytes
}

// ReassemblyStats contains counts only; observation does not expire retained parts.
type ReassemblyStats struct {
	Objects, Bytes             int
	Expired, GenerationDropped uint64
}

func (r *Reassembler) Stats() ReassemblyStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ReassemblyStats{len(r.parts), r.bytes, r.expired, r.generationDropped}
}
