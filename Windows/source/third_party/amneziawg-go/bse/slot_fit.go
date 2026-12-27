// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

// FitWholePackets plans ordered prefixes without consuming PacketIDs or crypto nonces.
func (p *Packetizer) FitWholePackets(peer, generation uint64, packets [][]byte, slots []Slot) ([]int, uint64, error) {
	if peer != p.peer || generation != p.generation || len(packets) == 0 || len(packets) > MaxRecords || len(slots) == 0 || len(slots) > maxEpisodeSlots {
		return nil, 0, ErrPacketization
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var escape uint64
	for _, packet := range packets {
		if _, err := ValidateIP(packet, p.maxInner); err != nil {
			return nil, 0, err
		}
		if p.overhead+8+len(packet) > p.outerLimit {
			return nil, 0, ErrPacketization
		}
		// Per-IP cost bounds every suffix even when prefix removal loses aggregation savings.
		escape += DefenseCost(uint64(p.overhead+8+len(packet)), uint64(p.coreOverhead+len(packet)))
	}
	counts := make([]int, len(slots))
	next := 0
	for i, slot := range slots {
		if uint64(slot.OuterBytes) > uint64(p.outerLimit) || uint64(slot.OuterBytes) < uint64(p.overhead+4) {
			return nil, 0, ErrPacketization
		}
		space := int(slot.OuterBytes) - p.overhead - 4
		for next < len(packets) && len(packets[next])+4 <= space {
			space -= len(packets[next]) + 4
			counts[i]++
			next++
		}
	}
	if next != len(packets) {
		return nil, 0, ErrPacketization
	}
	return counts, escape, nil
}
