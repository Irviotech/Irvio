// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
	"time"
)

func TestSlotFramesPreserveFragmentIdentityAndCredit(t *testing.T) {
	p, _ := NewPacketizer(1, 2, 800, 1500, 12, false)
	ip := sizedIP(1401)
	slots := []Slot{{OuterBytes: 100}, {OuterBytes: 800}, {OuterBytes: 800}}
	frames, counts, escape, err := p.PlanSlotFrames(1, 2, [][]byte{ip}, slots)
	if err != nil || len(frames) != 2 || !reflect.DeepEqual(counts, []int{0, 1, 1}) {
		t.Fatal(counts, err)
	}
	if p.nextID != 1 {
		t.Fatal("fragment planned more than once", p.nextID)
	}
	var credit, cost uint64
	r, _ := NewReassembler(64, 1<<20, 1500)
	var id uint64
	for i, frame := range frames {
		credit += frame.CoreCredit
		cost += DefenseCost(frame.OuterBytes, frame.CoreCredit)
		c, err := Parse(frame.Plaintext)
		if err != nil || len(c.Records) != 1 || c.Records[0].Type != Fragment {
			t.Fatal(c, err)
		}
		body := c.Records[0].Body
		if i == 0 {
			id = binary.BigEndian.Uint64(body[:8])
		} else if binary.BigEndian.Uint64(body[:8]) != id {
			t.Fatal("fragment identity changed")
		}
		got, err := r.Add(1, 2, body, time.Unix(1, 0))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && got != nil || i == 1 && !bytes.Equal(got, ip) {
			t.Fatal("wrong reassembly")
		}
	}
	if credit != uint64(len(ip)+60) || cost != escape {
		t.Fatal("credit/escape accounting", credit, cost, escape)
	}
	for start := range frames {
		var suffix uint64
		for _, frame := range frames[start:] {
			suffix += DefenseCost(frame.OuterBytes, frame.CoreCredit)
		}
		if suffix > escape {
			t.Fatal("unfunded frame remainder")
		}
	}
	clear(ip)
	if frames[0].Plaintext[0] != Marker {
		t.Fatal("input aliases prepared frame")
	}
	if _, _, _, err := p.PlanSlotFrames(1, 2, [][]byte{sizedIP(1401)}, slots[:2]); err == nil {
		t.Fatal("incomplete fragment plan accepted")
	}
	if p.nextID != 2 {
		t.Fatal("rejected plan reused fragment identity")
	}
	next, _, _, err := p.PlanSlotFrames(1, 2, [][]byte{sizedIP(1401)}, slots)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := Parse(next[0].Plaintext)
	if binary.BigEndian.Uint64(c.Records[0].Body[:8]) != 2 {
		t.Fatal("PacketID reused after rejection")
	}
}
