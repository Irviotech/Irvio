// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestPrepareTUNPacketPaddingChanges(t *testing.T) {
	for _, offset := range []int{16, 41, 80} {
		for _, padding := range []uint32{0, 12, 25, 64} {
			elem := &QueueOutboundElement{buffer: new([MaxMessageSize]byte)}
			data := bytes.Repeat([]byte{1, 2, 3, 4}, 20)
			copy(elem.buffer[offset:], data)
			if !elem.prepareTUNPacket(offset, len(data), padding) || elem.padding != padding || !bytes.Equal(elem.packet, data) {
				t.Fatal(offset, padding)
			}
		}
	}
	elem := &QueueOutboundElement{buffer: new([MaxMessageSize]byte)}
	if elem.prepareTUNPacket(16, MaxMessageSize-16, 25) || elem.prepareTUNPacket(16, 40, ^uint32(0)) || elem.prepareTUNPacket(-1, 40, 0) {
		t.Fatal("invalid buffer bounds accepted")
	}
}

type firstReadGate struct {
	tun.Device
	once, closeOnce sync.Once
	entered         chan int
	release, closed chan struct{}
}

func (g *firstReadGate) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	g.once.Do(func() {
		g.entered <- offset
		select {
		case <-g.release:
		case <-g.closed:
		}
	})
	select {
	case <-g.closed:
		return 0, net.ErrClosed
	default:
	}
	return g.Device.Read(bufs, sizes, offset)
}

func (g *firstReadGate) Close() error {
	g.closeOnce.Do(func() { close(g.closed) })
	return g.Device.Close()
}

func TestFirstTransportUsesConfiguredPadding(t *testing.T) {
	for _, hp := range []bool{false, true} {
		t.Run(fmt.Sprintf("header-protection-%t", hp), func(t *testing.T) {
			options := []string{"s1", "16", "s2", "16", "s3", "16", "s4", "25"}
			// Public deterministic test material, never used by a live endpoint.
			if hp {
				options = append(options, "header_protection_key", strings.Repeat("11", 32))
			}
			cfg, endpoints := genConfigs(t, options...)
			var pair testPair
			var gates [2]*firstReadGate
			for i := range pair {
				p := &pair[i]
				p.tun = tuntest.NewChannelTUN()
				p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
				g := &firstReadGate{Device: p.tun.TUN(), entered: make(chan int, 1), release: make(chan struct{}), closed: make(chan struct{})}
				gates[i] = g
				p.dev = NewDevice(g, conn.NewDefaultBind(), NewLogger(LogLevelError, "padding-test"))
				t.Cleanup(p.dev.Close)
				select {
				case offset := <-g.entered:
					if offset != MessageTransportHeaderSize {
						t.Fatal("unexpected initial offset", offset)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("TUN read not entered")
				}
				if err := p.dev.IpcSet(cfg[i]); err != nil {
					t.Fatal(err)
				}
				if err := p.dev.Up(); err != nil {
					t.Fatal(err)
				}
				endpoints[i^1] = fmt.Sprintf(endpoints[i^1], p.dev.net.port)
			}
			for i := range pair {
				if err := pair[i].dev.IpcSet(endpoints[i]); err != nil {
					t.Fatal(err)
				}
				close(gates[i].release)
			}
			pair.Send(t, Ping, nil)
			pair.Send(t, Pong, nil)
		})
	}
}
