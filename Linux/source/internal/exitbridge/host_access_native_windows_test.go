// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitbridge

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/Irviodotnet/Irvio/internal/tunnel"
	"github.com/Irviodotnet/Irvio/internal/winfirewall"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type hostAccessAuditTUN struct {
	tun.Device
	mu   sync.Mutex
	seen map[packetFrame]int
}

func (a *hostAccessAuditTUN) Write(bufs [][]byte, offset int) (int, error) {
	n, err := a.Device.Write(bufs, offset)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range bufs {
		if offset >= 0 && offset <= len(p) {
			if m, ok := frame(p[offset:]); ok {
				a.seen[m]++
			}
		}
	}
	return n, err
}

func (a *hostAccessAuditTUN) count(m packetFrame) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seen[m]
}

func TestNativeWindowsPrivateHostAccess(t *testing.T) {
	testNativeWindowsPrivateHostAccess(t, false, false)
}

func TestBSE2NativeWindowsPrivateHostAccess(t *testing.T) {
	testNativeWindowsPrivateHostAccess(t, true, false)
}

func TestBSE2ControlledNativeWindowsPrivateHostAccess(t *testing.T) {
	testNativeWindowsPrivateHostAccess(t, true, true)
}

func testNativeWindowsPrivateHostAccess(t *testing.T, required, controlled bool) {
	if os.Getenv("IRVIO_WINDOWS_HOST_ACCESS_TEST") != "1" {
		t.Skip("isolated elevated Windows VM required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var config awg.Config
	if required {
		domain, err := bse.NewHighResolutionSendDomain(1000000)
		if err != nil {
			t.Fatal(err)
		}
		caps, err := bse.ParseCapabilities([]byte{1, 0, 0, 0})
		if err != nil {
			t.Fatal(err)
		}
		config.Obfuscation.HeaderProtection = awg.HeaderProtectionKey{1}
		config.Obfuscation.InitPadding, config.Obfuscation.ResponsePadding = 16, 16
		config.Obfuscation.CookiePadding, config.Obfuscation.TransportPadding = 16, 25
		config.BSE = &awg.BSEConfig{Domain: domain, LocalRX: caps, OuterMTU: 1400}
		if controlled {
			mode := bse.ModeProfile{MinSlots: 2, MaxSlots: 4, MinInterval: 100 * time.Microsecond, MaxInterval: 250 * time.Microsecond, MinOuterBytes: 128, MaxOuterBytes: 1400}
			config.BSE.ControlledScheduler = true
			config.BSE.ModePolicy = bse.ModePolicy{ActivityWindow: 100 * time.Millisecond, BulkQueueBytes: 16 * 1024}
			config.BSE.Schedule = bse.ScheduleProfile{Active: mode, Bulk: mode, MaxHold: time.Millisecond}
		}
	}
	host := netip.MustParseAddr("10.253.245.1")
	a, b := host.Next(), host.Next().Next()
	owner, err := tunnel.NewWindows(tunnel.Config{Name: fmt.Sprintf("IRVIO-H%d", os.Getpid()), Addresses: []netip.Prefix{netip.PrefixFrom(host, 24)}})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	borrowed, err := owner.Borrow()
	if err != nil {
		t.Fatal(err)
	}
	var allow atomic.Bool
	hostWrites := &hostAccessAuditTUN{Device: borrowed, seen: make(map[packetFrame]int)}
	bridge, err := New(Config{TUN: hostWrites, Control: netip.AddrPortFrom(host, 51822), Limit: 8,
		HostAccess: func(src netip.Addr) bool { return allow.Load() && src == a },
		Forward:    func(context.Context, *Peer, []byte) error { return ErrStale },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	decrypted := &hostAccessAuditTUN{Device: bridge, seen: make(map[packetFrame]int)}
	exit := newEncryptedNodeConfig(t, decrypted, config)
	clients := make(map[netip.Addr]*hostTUN)
	nodes := make(map[netip.Addr]*encryptedNode)
	for _, addr := range []netip.Addr{a, b} {
		if _, err := bridge.Attach(addr, false); err != nil {
			t.Fatal(err)
		}
		h := newHostTUN()
		clients[addr] = h
		d := newEncryptedNodeConfig(t, h, config)
		nodes[addr] = d
		addEncryptedPeer(t, exit, d, netip.PrefixFrom(addr, 32))
		addEncryptedPeer(t, d, exit, netip.MustParsePrefix("0.0.0.0/0"))
		handshake(t, ctx, d, exit)
	}
	deny := func(src netip.Addr, target netip.AddrPort, port uint16) {
		t.Helper()
		clients[src].read <- controlSegment(src, host, port, target.Port(), 1000, 0, 2, nil)
		m := packetFrame{src: src, dst: host, tcp: true, sport: port, dport: target.Port()}
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if decrypted.count(m) == 0 {
			t.Fatal("denial unproven: probe did not reach authenticated bridge", m)
		}
		if hostWrites.count(m) != 0 {
			t.Fatal("unauthorized SYN reached native host", m)
		}
	}
	for _, port := range []uint16{22, 3389, 5900} {
		target := netip.AddrPortFrom(host, port)
		l, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(target))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		rule, err := winfirewall.OpenOwnedHostService(filepath.Join(t.TempDir(), "rule"), owner.LUID(), target, a)
		if err != nil {
			t.Fatal(err)
		}
		defer rule.Close()
		if err := rule.Install(); err != nil {
			t.Fatal(err)
		}
		deny(a, target, 32000)
		allow.Store(true)
		nativeControlRoundtrip(t, ctx, l, clients[a], a, target, 32001)
		if hostWrites.count(packetFrame{src: a, dst: host, tcp: true, sport: 32001, dport: port}) == 0 {
			t.Fatal("native host audit missed positive control")
		}
		deny(b, target, 32002)
		allow.Store(false)
		bridge.HostAccessBarrier()
		deny(a, target, 32003)
		if err := rule.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if controlled {
		for name, node := range map[string]*encryptedNode{"host": exit, "authorized-client": nodes[a]} {
			stats := node.transport.BSEStats()
			t.Logf("HOST_ACCESS_SCHEDULER node=%s stats=%+v", name, stats)
			if stats.ScheduledBatches == 0 || stats.CompletedSchedules == 0 {
				t.Error("controlled scheduler not exercised", name)
			}
		}
	}
}
