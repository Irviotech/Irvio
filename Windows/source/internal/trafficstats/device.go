// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package trafficstats

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// IPBytes survives transport generations and excludes the tunnel control TCP connection.
type IPBytes struct{ upload, download atomic.Uint64 }

func (c *IPBytes) Bytes() (uint64, uint64) { return c.upload.Load(), c.download.Load() }

type countedDevice struct {
	tun.Device
	counts  *IPBytes
	control netip.AddrPort
}

func (c *IPBytes) Wrap(device tun.Device, control netip.AddrPort) tun.Device {
	return &countedDevice{Device: device, counts: c, control: control}
}

func (d *countedDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.Device.Read(bufs, sizes, offset)
	for i := 0; i < n && i < len(bufs) && i < len(sizes); i++ {
		if offset >= 0 && sizes[i] >= 0 && offset <= len(bufs[i]) && sizes[i] <= len(bufs[i])-offset {
			d.counts.upload.Add(d.bytes(bufs[i][offset:offset+sizes[i]], true))
		}
	}
	return n, err
}

func (d *countedDevice) Write(bufs [][]byte, offset int) (int, error) {
	n, err := d.Device.Write(bufs, offset)
	for i := 0; i < n && i < len(bufs); i++ {
		if offset >= 0 && offset <= len(bufs[i]) {
			d.counts.download.Add(d.bytes(bufs[i][offset:], false))
		}
	}
	return n, err
}

func (d *countedDevice) bytes(p []byte, outbound bool) uint64 {
	if len(p) < 20 {
		return 0
	}
	var remote netip.Addr
	var protocol byte
	var header, total int
	switch p[0] >> 4 {
	case 4:
		header = int(p[0]&15) * 4
		total = int(binary.BigEndian.Uint16(p[2:4]))
		protocol = p[9]
		if header < 20 || total < header || total > len(p) {
			return 0
		}
		start := 12
		if outbound {
			start = 16
		}
		remote = netip.AddrFrom4([4]byte(p[start : start+4]))
	case 6:
		if len(p) < 40 {
			return 0
		}
		header = 40
		total = 40 + int(binary.BigEndian.Uint16(p[4:6]))
		protocol = p[6]
		if total > len(p) {
			return 0
		}
		start := 8
		if outbound {
			start = 24
		}
		remote = netip.AddrFrom16([16]byte(p[start : start+16]))
	default:
		return 0
	}
	if protocol == 6 && remote == d.control.Addr() && total >= header+4 {
		port := header
		if outbound {
			port += 2
		}
		if binary.BigEndian.Uint16(p[port:port+2]) == d.control.Port() {
			return 0
		}
	}
	return uint64(total)
}
