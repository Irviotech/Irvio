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

var ErrCaps = errors.New("invalid BSE/2 RX_CAPS")

var ErrFeatureUnconfirmed = errors.New("BSE FEATURE_UNCONFIRMED")

// Capabilities owns immutable bytes, independent of the receive-buffer lifetime.
type Capabilities struct{ wire string }

// Catalog identifies the one currently specified extension without loading code.
type Catalog struct {
	ID            [16]byte
	Revision      uint32
	MaxDurationMS uint16
}

func ParseCapabilities(body []byte) (Capabilities, error) {
	if len(body) < 4 || len(body) > 512 || body[0] != 1 || body[1] != 0 {
		return Capabilities{}, ErrCaps
	}
	count := int(binary.BigEndian.Uint16(body[2:4]))
	if count > 32 {
		return Capabilities{}, ErrCaps
	}
	offset := 4
	var previous uint32
	for i := 0; i < count; i++ {
		if len(body)-offset < 6 {
			return Capabilities{}, ErrCaps
		}
		id := binary.BigEndian.Uint16(body[offset : offset+2])
		rev := binary.BigEndian.Uint16(body[offset+2 : offset+4])
		n := int(binary.BigEndian.Uint16(body[offset+4 : offset+6]))
		pair := uint32(id)<<16 | uint32(rev)
		offset += 6
		if id == 0 || id == 65535 || rev == 0 || pair <= previous || n > len(body)-offset {
			return Capabilities{}, ErrCaps
		}
		if id == 1 && rev == 1 {
			params := body[offset : offset+n]
			if n != 22 || bytes.Equal(params[:16], make([]byte, 16)) || binary.BigEndian.Uint32(params[16:20]) == 0 {
				return Capabilities{}, ErrCaps
			}
			duration := binary.BigEndian.Uint16(params[20:22])
			if duration == 0 || duration > 1000 {
				return Capabilities{}, ErrCaps
			}
		}
		previous = pair
		offset += n
	}
	if offset != len(body) {
		return Capabilities{}, ErrCaps
	}
	return Capabilities{wire: string(body)}, nil
}

// Bytes returns a copy, never exposing mutable snapshot storage.
func (c Capabilities) Bytes() []byte { return []byte(c.wire) }

func (c Capabilities) Valid() bool { return len(c.wire) >= 4 }

func (c Capabilities) Catalog() (Catalog, bool) {
	if !c.Valid() {
		return Catalog{}, false
	}
	b := []byte(c.wire)
	for offset := 4; offset < len(b); {
		id := binary.BigEndian.Uint16(b[offset : offset+2])
		rev := binary.BigEndian.Uint16(b[offset+2 : offset+4])
		n := int(binary.BigEndian.Uint16(b[offset+4 : offset+6]))
		offset += 6
		if id == 1 && rev == 1 {
			var result Catalog
			copy(result.ID[:], b[offset:offset+16])
			result.Revision = binary.BigEndian.Uint32(b[offset+16 : offset+20])
			result.MaxDurationMS = binary.BigEndian.Uint16(b[offset+20 : offset+22])
			return result, true
		}
		offset += n
	}
	return Catalog{}, false
}

type CapsResult uint8

const (
	CapsIgnored CapsResult = iota
	CapsAccepted
	CapsRepeated
	CapsConflict
)

// KeyCapabilities is owned by exactly one keypair, never reused across rekey.
type KeyCapabilities struct {
	mu           sync.Mutex
	local        Capabilities
	remote       Capabilities
	required     Capabilities
	hints        coverHintState
	current      bool
	confirmed    bool
	retired      bool
	firstClaimed bool
	clock        func() (time.Time, error)
	clockLast    time.Time
	clockFailure error
}

// NewKeyCapabilities publishes local receive permission before send is possible.
func NewKeyCapabilities(local Capabilities) (*KeyCapabilities, error) {
	return NewKeyCapabilitiesRequired(local, Capabilities{})
}

// ValidateRequired rejects requirements for extensions this implementation cannot interpret.
func (c Capabilities) ValidateRequired() error {
	if c.wire == "" || c.Valid() && c.wire[2:4] == "\x00\x00" {
		return nil
	}
	if _, ok := c.Catalog(); !ok || c.wire[2:4] != "\x00\x01" {
		return ErrCaps
	}
	return nil
}

func NewKeyCapabilitiesRequired(local, required Capabilities) (*KeyCapabilities, error) {
	return NewKeyCapabilitiesWithCover(local, required, CoverPolicy{})
}

func NewKeyCapabilitiesWithCover(local, required Capabilities, policy CoverPolicy) (*KeyCapabilities, error) {
	if !local.Valid() {
		return nil, ErrCaps
	}
	if err := required.ValidateRequired(); err != nil {
		return nil, err
	}
	return &KeyCapabilities{local: local, required: required, hints: coverHintState{policy: policy}}, nil
}

// CanSendUseful checks this exact keypair's immutable receive advertisement, not another generation.
func (k *KeyCapabilities) CanSendUseful() error {
	_, err := k.UsefulSendStatus()
	return err
}

// UsefulSendStatus returns a same-lock diagnostic without changing admission errors.
func (k *KeyCapabilities) UsefulSendStatus() (string, error) {
	if k == nil {
		return "KEY_UNAVAILABLE", ErrCaps
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.retired {
		return "KEY_RETIRED", ErrCaps
	}
	required, needed := k.required.Catalog()
	if !needed {
		return "", nil
	}
	if !k.remote.Valid() {
		return "PEER_CAPS_NOT_RECEIVED", ErrFeatureUnconfirmed
	}
	remote, ok := k.remote.Catalog()
	if !ok {
		return "FEATURE_NOT_ADVERTISED", ErrFeatureUnconfirmed
	}
	if remote.ID != required.ID || remote.Revision != required.Revision || remote.MaxDurationMS < required.MaxDurationMS {
		return "FEATURE_PARAMS_UNUSABLE", ErrFeatureUnconfirmed
	}
	return "", nil
}

// Activate must be called at the adapter's serialized key transition boundary.
func (k *KeyCapabilities) Activate(confirmed bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.retired {
		k.current = true
		k.confirmed = confirmed
	}
}

// Supersede stops new announcements while retaining old in-flight decoders.
func (k *KeyCapabilities) Supersede() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.current = false
}

func (k *KeyCapabilities) Retire() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.retired = true
	k.current = false
}

func (k *KeyCapabilities) Local() (Capabilities, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.local, !k.retired
}

// ClaimFirst queues at most one initial request, independently of remote caps.
func (k *KeyCapabilities) ClaimFirst() (Capabilities, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.retired || !k.current || !k.confirmed || k.firstClaimed || !k.local.Valid() || k.local.wire[2:4] == "\x00\x00" {
		return Capabilities{}, false
	}
	k.firstClaimed = true
	return k.local, true
}

// Accept is called only after full container validation and AWG authentication.
func (k *KeyCapabilities) Accept(body []byte) CapsResult {
	c, err := ParseCapabilities(body)
	if err != nil {
		return CapsIgnored
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.retired || !k.current || !k.confirmed {
		return CapsIgnored
	}
	if !k.remote.Valid() {
		k.remote = c
		return CapsAccepted
	}
	if k.remote.wire == c.wire {
		return CapsRepeated
	}
	return CapsConflict
}

func (k *KeyCapabilities) Remote() (Capabilities, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.remote, !k.retired && k.remote.Valid()
}
