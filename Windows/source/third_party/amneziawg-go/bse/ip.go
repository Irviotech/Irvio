// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

var ErrIP = errors.New("invalid BSE inner IP")

// ValidateIP checks one exact packet; the adapter must separately check AllowedIPs.
func ValidateIP(packet []byte, maxInner int) (netip.Addr, error) {
	if len(packet) == 0 || len(packet) > maxInner || len(packet) > 65535 {
		return netip.Addr{}, ErrIP
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return netip.Addr{}, ErrIP
		}
		header := int(packet[0]&15) * 4
		if header < 20 || header > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
			return netip.Addr{}, ErrIP
		}
		var src [4]byte
		copy(src[:], packet[12:16])
		return netip.AddrFrom4(src), nil
	case 6:
		if len(packet) < 40 {
			return netip.Addr{}, ErrIP
		}
		payload := int(binary.BigEndian.Uint16(packet[4:6]))
		if payload+40 != len(packet) {
			return netip.Addr{}, ErrIP
		}
		var src [16]byte
		copy(src[:], packet[8:24])
		return netip.AddrFrom16(src), nil
	default:
		return netip.Addr{}, ErrIP
	}
}
