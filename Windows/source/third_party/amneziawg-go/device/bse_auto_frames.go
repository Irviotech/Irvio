// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "github.com/amnezia-vpn/amneziawg-go/v3/bse"

func framePayloads(frames []bse.Datagram) ([][]byte, []int, error) {
	packets, useful := make([][]byte, len(frames)), make([]int, len(frames))
	for i, frame := range frames {
		packets[i] = frame.Plaintext
		container, err := bse.Parse(frame.Plaintext)
		if err != nil {
			return nil, nil, err
		}
		for _, record := range container.Records {
			switch record.Type {
			case bse.FullIP:
				useful[i] += len(record.Body)
			case bse.Fragment:
				useful[i] += len(record.Body) - 12
			default:
				return nil, nil, bse.ErrSchedule
			}
		}
		if useful[i] == 0 {
			return nil, nil, bse.ErrSchedule
		}
	}
	return packets, useful, nil
}

func (s *bseAutoScheduler) takeFrameMetadata(controller *bse.ModeController, index int, packets [][]byte) (bse.Datagram, error) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if len(packets) != 1 || index < 0 || index >= len(s.frames) || index >= len(s.frameBytes) || s.frameBytes[index] > s.queuedBytes {
		return bse.Datagram{}, bse.ErrSchedule
	}
	frame := s.frames[index]
	frame.Plaintext = packets[0]
	s.queuedBytes -= s.frameBytes[index]
	_ = controller.SetQueueNow(uint64(s.queuedBytes))
	return frame, nil
}

func (s *bseAutoScheduler) exitFrameMetadata(packets [][]byte) ([]bse.Datagram, error) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if len(packets) == 0 || len(packets) > len(s.frames) {
		return nil, bse.ErrSchedule
	}
	// A prepared but unsent prefix still belongs to the remaining frame suffix.
	rest := append([]bse.Datagram(nil), s.frames[len(s.frames)-len(packets):]...)
	for i := range rest {
		rest[i].Plaintext = packets[i]
	}
	return rest, nil
}

func (s *bseAutoScheduler) resetFrameMetadata() {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	s.frames, s.frameBytes = nil, nil
}
