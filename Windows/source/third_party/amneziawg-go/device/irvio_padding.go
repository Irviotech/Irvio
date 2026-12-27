// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

// prepareTUNPacket uses post-read S4 and preserves room for the transport tag.
func (elem *QueueOutboundElement) prepareTUNPacket(readOffset, size int, padding uint32) bool {
	if elem.buffer == nil || readOffset < 0 || size < 1 || readOffset > len(elem.buffer) || size > len(elem.buffer)-readOffset || uint64(padding) > uint64(len(elem.buffer)-MessageTransportSize) {
		return false
	}
	offset := int(padding) + MessageTransportHeaderSize
	tagSize := MessageTransportSize - MessageTransportHeaderSize
	if size > len(elem.buffer)-offset-tagSize {
		return false
	}
	if offset != readOffset {
		copy(elem.buffer[offset:offset+size], elem.buffer[readOffset:readOffset+size])
	}
	elem.packet = elem.buffer[offset : offset+size]
	elem.padding = padding
	return true
}
