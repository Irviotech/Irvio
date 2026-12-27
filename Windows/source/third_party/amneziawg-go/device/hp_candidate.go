// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "golang.org/x/crypto/chacha20"

// hpCandidate is structural evidence only; peer ownership and authentication are separate gates.
type hpCandidate struct {
	messageType uint32
	padding     uint32
	size        int
	headerSize  int
	header      [MessageInitiationSize]byte
}

// inspectHP never mutates the datagram, allowing a second bounded profile trial.
func (device *Device) inspectHP(packet []byte, key HeaderCipherKey) (hpCandidate, bool) {
	var result hpCandidate
	if len(packet) < MinMessageSize {
		return result, false
	}
	var cipher *chacha20.Cipher
	var mask [4]byte
	if !key.IsZero() {
		var err error
		cipher, err = chacha20.NewUnauthenticatedCipher(key[:], packet[:HeaderCipherNonceSize])
		if err != nil {
			return result, false
		}
		cipher.XORKeyStream(mask[:], mask[:])
	}
	size, kind, padding := device.DeterminePacketTypeAndPadding(packet, mask[:])
	if kind == MessageUnknownType || uint64(padding) > uint64(len(packet)) {
		return result, false
	}
	headerSize := size
	if kind == MessageTransportType {
		size = len(packet) - int(padding)
		headerSize = MessageTransportHeaderSize
	}
	if size < MessageTransportHeaderSize || headerSize > len(result.header) || int(padding) > len(packet)-size {
		return result, false
	}
	result.messageType, result.padding, result.size, result.headerSize = kind, padding, size, headerSize
	copy(result.header[:headerSize], packet[int(padding):int(padding)+headerSize])
	if cipher != nil {
		applyHash(result.header[:4], result.header[:4], mask[:])
		cipher.XORKeyStream(result.header[4:headerSize], result.header[4:headerSize])
	}
	return result, true
}

func (candidate *hpCandidate) apply(packet []byte) []byte {
	decoded := packet[int(candidate.padding) : int(candidate.padding)+candidate.size]
	copy(decoded[:candidate.headerSize], candidate.header[:candidate.headerSize])
	return decoded
}
