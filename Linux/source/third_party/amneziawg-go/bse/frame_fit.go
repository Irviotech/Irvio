// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

// PlanSlotFrames packetizes once; callers must retain these exact frames for scheduled and exit sends.
func (p *Packetizer) PlanSlotFrames(peer, generation uint64, packets [][]byte, slots []Slot) ([]Datagram, []int, uint64, error) {
	if len(packets) == 0 || len(slots) == 0 || len(slots) > maxEpisodeSlots {
		return nil, nil, 0, ErrPacketization
	}
	frames, err := p.Plan(peer, generation, packets)
	if err != nil {
		return nil, nil, 0, err
	}
	ok := false
	defer func() {
		if !ok {
			for _, frame := range frames {
				clear(frame.Plaintext)
			}
		}
	}()
	if len(frames) > MaxRecords {
		return nil, nil, 0, ErrPacketization
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := make([]int, len(slots))
	next := 0
	for i, slot := range slots {
		if uint64(slot.OuterBytes) > uint64(p.outerLimit) || uint64(slot.OuterBytes) < uint64(p.overhead+4) {
			return nil, nil, 0, ErrPacketization
		}
		if next < len(frames) && frames[next].OuterBytes <= uint64(slot.OuterBytes) {
			counts[i] = 1
			next++
		}
	}
	if next != len(frames) {
		return nil, nil, 0, ErrPacketization
	}
	var escape uint64
	for _, frame := range frames {
		// Reject a family/path change between packetization and fit; final send must fence it again.
		if frame.OuterBytes != uint64(p.overhead+len(frame.Plaintext)) || frame.OuterBytes > uint64(p.outerLimit) {
			return nil, nil, 0, ErrPacketization
		}
		escape += DefenseCost(frame.OuterBytes, frame.CoreCredit)
	}
	ok = true
	return frames, counts, escape, nil
}
