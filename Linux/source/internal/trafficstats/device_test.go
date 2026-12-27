// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package trafficstats

import (
	"encoding/binary"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"io"
	"net/netip"
	"testing"
)

type accountingDevice struct {
	tun.Device
	packet []byte
	writes int
	err    error
}

func (d accountingDevice) Read(b [][]byte, s []int, o int) (int, error) {
	copy(b[0][o:], d.packet)
	s[0] = len(d.packet)
	return 1, d.err
}
func (d accountingDevice) Write(_ [][]byte, _ int) (int, error) { return d.writes, d.err }

func accountingPacket(v6 bool, protocol byte, remote netip.AddrPort, outbound bool) []byte {
	size, header := 40, 20
	if v6 {
		size, header = 60, 40
	}
	p := make([]byte, size)
	if v6 {
		p[0] = 0x60
		p[6] = protocol
		binary.BigEndian.PutUint16(p[4:6], uint16(size-header))
		start := 8
		if outbound {
			start = 24
		}
		copy(p[start:], remote.Addr().AsSlice())
	} else {
		p[0] = 0x45
		p[9] = protocol
		binary.BigEndian.PutUint16(p[2:4], uint16(size))
		start := 12
		if outbound {
			start = 16
		}
		copy(p[start:], remote.Addr().AsSlice())
	}
	port := header
	if outbound {
		port += 2
	}
	binary.BigEndian.PutUint16(p[port:], remote.Port())
	return p
}

func TestClientIPAccounting(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		control := netip.MustParseAddrPort("10.0.0.1:51822")
		if v6 {
			control = netip.MustParseAddrPort("[fd00::1]:51822")
		}
		var counts IPBytes
		for generation := uint64(1); generation <= 2; generation++ {
			up := accountingPacket(v6, 17, control, true)
			down := accountingPacket(v6, 17, control, false)
			dev := counts.Wrap(accountingDevice{packet: up, err: io.EOF}, control)
			n, err := dev.Read([][]byte{make([]byte, 128)}, make([]int, 1), 16)
			if n != 1 || err != io.EOF {
				t.Fatal(n, err)
			}
			dev = counts.Wrap(accountingDevice{writes: 1, err: io.ErrShortWrite}, control)
			n, err = dev.Write([][]byte{append(make([]byte, 16), down...), down}, 16)
			if n != 1 || err != io.ErrShortWrite {
				t.Fatal(n, err)
			}
			for _, outbound := range []bool{false, true} {
				d := dev.(*countedDevice)
				if d.bytes(accountingPacket(v6, 6, control, outbound), outbound) != 0 {
					t.Fatal("control counted")
				}
				if d.bytes([]byte{0}, outbound) != 0 {
					t.Fatal("invalid counted")
				}
			}
			upload, download := counts.Bytes()
			if upload != generation*uint64(len(up)) || download != generation*uint64(len(down)) {
				t.Fatal(upload, download)
			}
		}
	}
}
