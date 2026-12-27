// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "encoding/binary"

func (device *Device) allowsHP(key HeaderCipherKey, peer *Peer) bool {
	if peer == nil {
		return false
	}
	if profile := peer.upstreamHP.Load(); profile != nil {
		return profile.key == key && profile.allows(peer)
	}
	device.headerProtection.RLock()
	defer device.headerProtection.RUnlock()
	return device.headerProtection.key == key
}

// receiveHPCandidate tries at most two values; endpoint addresses never select identity.
func (device *Device) receiveHPCandidate(packet []byte) (hpCandidate, HeaderCipherKey, bool) {
	var keys [2]HeaderCipherKey
	device.headerProtection.RLock()
	keys[0] = device.headerProtection.key
	device.headerProtection.RUnlock()
	count := 1
	device.upstreamHP.Lock()
	for _, profile := range device.upstreamHP.owners {
		if profile != nil && !profile.retired.Load() && profile.key != keys[0] {
			keys[1] = profile.key
			count = 2
			break
		}
	}
	device.upstreamHP.Unlock()
	for _, key := range keys[:count] {
		candidate, ok := device.inspectHP(packet, key)
		if !ok {
			continue
		}
		header := candidate.header[:candidate.headerSize]
		switch candidate.messageType {
		case MessageTransportType, MessageCookieReplyType:
			entry := device.indexTable.Lookup(binary.LittleEndian.Uint32(header[4:8]))
			if !device.allowsHP(key, entry.peer) || candidate.messageType == MessageTransportType && entry.keypair == nil {
				continue
			}
		case MessageResponseType:
			entry := device.indexTable.Lookup(binary.LittleEndian.Uint32(header[8:12]))
			if entry.handshake == nil || !device.allowsHP(key, entry.peer) || !device.cookieChecker.CheckMAC1(header) {
				continue
			}
		case MessageInitiationType:
			if !device.cookieChecker.CheckMAC1(header) {
				continue
			}
		default:
			continue
		}
		return candidate, key, true
	}
	return hpCandidate{}, HeaderCipherKey{}, false
}
