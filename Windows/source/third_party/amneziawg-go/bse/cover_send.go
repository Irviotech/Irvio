// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import "encoding/binary"

// EncodeHint requires a trusted receiver binding and this key's exact remote RX_CAPS for nonzero aliases.
func (k *KeyCapabilities) EncodeHint(binding CoverPolicy, id, duration uint16) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.clockFailure != nil || k.retired || !k.current || !k.confirmed {
		return nil, ErrSchedule
	}
	if duration == 0 || duration > 1000 {
		return nil, ErrSchedule
	}
	limit := binding.limit(k.remote, id)
	if limit == 0 || duration > limit {
		return nil, ErrFeatureUnconfirmed
	}
	body := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(body[2:], id)
	binary.BigEndian.PutUint16(body[4:], duration)
	return body, nil
}

// CoverHintDatagram has zero useful credit and still requires normal domain admission.
func (p *Packetizer) CoverHintDatagram(body []byte) (Datagram, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	plain, err := Encode([]Record{{Type: Control, Body: body}}, nil)
	if err != nil {
		return Datagram{}, err
	}
	if p.overhead+len(plain) > p.outerLimit {
		return Datagram{}, ErrPacketization
	}
	return Datagram{Plaintext: plain, OuterBytes: uint64(p.overhead + len(plain))}, nil
}
