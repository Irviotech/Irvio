// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bse

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func sizedIP(n int) []byte {
	b := make([]byte, n)
	b[0] = 0x45
	b[12] = 10
	binary.BigEndian.PutUint16(b[2:4], uint16(n))
	return b
}

func TestPacketizerScheduledOuterSize(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		p, err := NewPacketizer(1, 1, 1500, 1500, 12, ipv6)
		if err != nil {
			t.Fatal(err)
		}
		frames, err := p.Plan(1, 1, [][]byte{sizedIP(100)})
		if err != nil {
			t.Fatal(err)
		}
		original := frames[0]
		padded, err := p.PadTo(original, 1000)
		if err != nil || padded.OuterBytes != 1000 || padded.CoreCredit != original.CoreCredit {
			t.Fatal(padded, err)
		}
		decoded, err := Parse(padded.Plaintext)
		if err != nil || len(decoded.Records) != 1 || !bytes.Equal(decoded.Records[0].Body, sizedIP(100)) {
			t.Fatal("records changed", err)
		}
		if len(decoded.Padding) != int(1000-original.OuterBytes) {
			t.Fatal("padding outside container accounting")
		}
		if DefenseCost(padded.OuterBytes, padded.CoreCredit) != 1000-original.CoreCredit {
			t.Fatal("padding not charged")
		}
		padded.Plaintext[0] = 0
		if original.Plaintext[0] != Marker {
			t.Fatal("padding alias")
		}
		for _, target := range []uint64{original.OuterBytes - 1, 1501, ^uint64(0)} {
			if _, err := p.PadTo(original, target); err == nil {
				t.Fatal("invalid target", target)
			}
		}
		dummy, _ := p.Dummy()
		cover, err := p.PadTo(dummy, 1200)
		if err != nil || cover.CoreCredit != 0 || DefenseCost(cover.OuterBytes, cover.CoreCredit) != 1200 {
			t.Fatal("dummy gained credit", err)
		}
		if err := p.SetPath(1500, !ipv6); err != nil {
			t.Fatal(err)
		}
		if _, err := p.PadTo(original, 1000); err == nil {
			t.Fatal("stale family framing accepted")
		}
	}
}

func TestPacketizerRFCExamples(t *testing.T) {
	p, _ := NewPacketizer(1, 1, 1500, 1500, 12, false)
	frames, err := p.Plan(1, 1, [][]byte{sizedIP(1400)})
	if err != nil || len(frames) != 1 || frames[0].OuterBytes != 1480 || frames[0].CoreCredit != 1460 {
		t.Fatal(frames, err)
	}
	frames, err = p.Plan(1, 1, [][]byte{sizedIP(100), sizedIP(100), sizedIP(100)})
	if err != nil || len(frames) != 1 || frames[0].OuterBytes != 388 || frames[0].CoreCredit != 480 {
		t.Fatal(frames, err)
	}
	p, _ = NewPacketizer(1, 1, 800, 1500, 12, false)
	frames, err = p.Plan(1, 1, [][]byte{sizedIP(1400)})
	if err != nil || len(frames) != 2 {
		t.Fatal(frames, err)
	}
	for _, frame := range frames {
		if frame.OuterBytes != 792 || frame.CoreCredit != 730 {
			t.Fatal(frame)
		}
	}
}

func TestPacketizerReceiveRoundTrip(t *testing.T) {
	p, _ := NewPacketizer(1, 2, 800, 1500, 12, false)
	packets := [][]byte{sizedIP(40), sizedIP(41), sizedIP(1401), sizedIP(100)}
	frames, err := p.Plan(1, 2, packets)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewReassembler(64, 1<<20, 1500)
	var received [][]byte
	var credit uint64
	for _, frame := range frames {
		if frame.OuterBytes > 800 {
			t.Fatal("PMTU exceeded")
		}
		credit += frame.CoreCredit
		c, err := Parse(frame.Plaintext)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range c.Records {
			if record.Type == FullIP {
				received = append(received, record.Body)
			} else {
				packet, err := r.Add(1, 2, record.Body, time.Unix(1, 0))
				if err != nil {
					t.Fatal(err)
				}
				if packet != nil {
					received = append(received, packet)
				}
			}
		}
	}
	if len(received) != len(packets) {
		t.Fatal(len(received))
	}
	var expected uint64
	for i, packet := range packets {
		expected += uint64(len(packet) + 60)
		if !bytes.Equal(packet, received[i]) {
			t.Fatal("packet altered")
		}
	}
	if credit != expected {
		t.Fatal(credit, expected)
	}
}

func TestPacketizerFencesAndPacketIDs(t *testing.T) {
	p, _ := NewPacketizer(1, 2, 800, 1500, 12, false)
	if _, err := p.Plan(1, 3, [][]byte{sizedIP(40)}); err == nil {
		t.Fatal("generation fence")
	}
	if _, err := p.Plan(2, 2, [][]byte{sizedIP(40)}); err == nil {
		t.Fatal("peer fence")
	}
	if _, err := p.Plan(1, 2, [][]byte{sizedIP(1500)}); err == nil {
		t.Fatal("requires three fragments")
	}
	p.nextID = ^uint64(0)
	frames, err := p.Plan(1, 2, [][]byte{sizedIP(1400)})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := Parse(frames[0].Plaintext)
	if binary.BigEndian.Uint64(c.Records[0].Body[:8]) != ^uint64(0) {
		t.Fatal("id changed")
	}
	if _, err = p.Plan(1, 2, [][]byte{sizedIP(1400)}); err == nil {
		t.Fatal("id wrapped")
	}
}

func TestPacketizerCopiesAndIPv6Overhead(t *testing.T) {
	p, _ := NewPacketizer(1, 1, 1500, 1500, 12, true)
	packet := sizedIP(100)
	frames, err := p.Plan(1, 1, [][]byte{packet})
	if err != nil {
		t.Fatal(err)
	}
	packet[12] = 99
	c, _ := Parse(frames[0].Plaintext)
	if c.Records[0].Body[12] != 10 || frames[0].OuterBytes != 200 || frames[0].CoreCredit != 180 {
		t.Fatal("ownership or IPv6 outer accounting")
	}
}

func TestPacketIDsSurvivePathChange(t *testing.T) {
	p, _ := NewPacketizer(1, 1, 800, 1500, 12, false)
	first, err := p.Plan(1, 1, [][]byte{sizedIP(1400)})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.SetPath(820, true); err != nil {
		t.Fatal(err)
	}
	second, err := p.Plan(1, 1, [][]byte{sizedIP(1400)})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Parse(first[0].Plaintext)
	b, _ := Parse(second[0].Plaintext)
	if binary.BigEndian.Uint64(a.Records[0].Body[:8]) == binary.BigEndian.Uint64(b.Records[0].Body[:8]) {
		t.Fatal("path change reused PacketID")
	}
	if second[0].OuterBytes != 812 {
		t.Fatal(second[0].OuterBytes)
	}
}
