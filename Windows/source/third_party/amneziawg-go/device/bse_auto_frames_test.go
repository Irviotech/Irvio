// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEAppendedFrameMetadata(t *testing.T) {
	ip := receiveIP(false, 1)
	var frames []bse.Datagram
	for i := 0; i < 4; i++ {
		part := i % 2
		wire := receiveWire(t, bse.Record{Type: bse.Fragment, Body: receiveFragment(uint64(i/2+1), part*14, 28, ip[part*14:(part+1)*14])})
		frames = append(frames, bse.Datagram{Plaintext: wire, CoreCredit: uint64(i + 1)})
	}
	packets, useful, err := framePayloads(frames)
	if err != nil {
		t.Fatal(err)
	}
	controller, err := bse.NewModeController(bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	s := &bseAutoScheduler{frames: append([]bse.Datagram(nil), frames[:2]...), frameBytes: append([]int(nil), useful[:2]...), queuedBytes: 28}
	first, err := s.takeFrameMetadata(controller, 0, packets[:1])
	if err != nil || first.CoreCredit != 1 || s.queuedBytes != 14 {
		t.Fatal(first, err, s.queuedBytes)
	}
	s.queueMu.Lock()
	s.frames = append(s.frames, frames[2:]...)
	s.frameBytes = append(s.frameBytes, useful[2:]...)
	s.queuedBytes += 28
	s.queueMu.Unlock()
	// The unsent prepared prefix plus two appended frames must resolve as the full suffix.
	rest, err := s.exitFrameMetadata(packets[1:])
	if err != nil || len(rest) != 3 {
		t.Fatal(rest, err)
	}
	for i, f := range rest {
		if f.CoreCredit != uint64(i+2) || !bytes.Equal(f.Plaintext, packets[i+1]) {
			t.Fatal("wrong suffix metadata", i, f)
		}
	}
	for i := 1; i < 4; i++ {
		f, err := s.takeFrameMetadata(controller, i, packets[i:i+1])
		if err != nil || f.CoreCredit != uint64(i+1) {
			t.Fatal("appended metadata missing", i, f, err)
		}
	}
	if s.queuedBytes != 0 {
		t.Fatal("queued bytes retained", s.queuedBytes)
	}
	if _, err := s.takeFrameMetadata(controller, 3, packets[3:]); err != bse.ErrSchedule || s.queuedBytes != 0 {
		t.Fatal("queue underflow", err)
	}
	if _, err := s.exitFrameMetadata(nil); err != bse.ErrSchedule {
		t.Fatal("empty exit accepted", err)
	}
	s.resetFrameMetadata()
	if s.frames != nil || s.frameBytes != nil {
		t.Fatal("metadata retained")
	}
}

func TestBSEFramePayloadsRejectNonData(t *testing.T) {
	for _, wire := range [][]byte{{1}, receiveWire(t), receiveWire(t, bse.Record{Type: bse.RxCaps, Body: []byte{1, 0, 0, 0}})} {
		if _, _, err := framePayloads([]bse.Datagram{{Plaintext: wire}}); err == nil {
			t.Fatal("non-data frame accepted")
		}
	}
}
