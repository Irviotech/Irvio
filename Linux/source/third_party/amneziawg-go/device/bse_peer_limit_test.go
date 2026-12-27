// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

type bseCeilingBind struct {
	conn.Bind
	limit     int
	oversized atomic.Uint64
}

func (b *bseCeilingBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	for _, packet := range packets {
		if len(packet)+28 > b.limit {
			b.oversized.Add(1)
			return fmt.Errorf("outer IPv4 datagram exceeds peer ceiling: %d > %d", len(packet)+28, b.limit)
		}
	}
	return b.Bind.Send(packets, endpoint)
}

func TestBSEPeerCeilingEncryptedUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{peerCeiling: 220, handshakeFirst: true})
}

func TestBSEPeerCeilingIsolation(t *testing.T) {
	for _, controlled := range []bool{false, true} {
		cfg, _ := genConfigs(t, "s1", "16", "s2", "16", "s3", "16", "s4", "25", "header_protection_key", strings.Repeat("11", 32))
		domain, err := bse.NewSendDomain(1_000_000, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		caps, err := bse.ParseCapabilities([]byte{1, 0, 0, 0})
		if err != nil {
			t.Fatal(err)
		}
		profile := BSEConfig{LocalRX: caps, Domain: domain, OuterMTU: 1400}
		if controlled {
			mode := bse.ModeProfile{MinSlots: 2, MaxSlots: 4, MinInterval: 100 * time.Microsecond, MaxInterval: 250 * time.Microsecond, MinOuterBytes: 128, MaxOuterBytes: 1400}
			profile.ControlledScheduler = true
			profile.ModePolicy = bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024}
			profile.Schedule = bse.ScheduleProfile{Active: mode, Bulk: mode, MaxHold: time.Millisecond}
		}
		d, err := NewDeviceConfigured(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "peer-limit"), cfg[0], &profile)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)
		for _, limit := range []int{-1, 0, 80, 65536} {
			if _, err := d.NewPeerWithBSELimit(NoisePublicKey{7}, HeaderCipherKey{}, limit); err == nil {
				t.Fatalf("invalid limit %d accepted", limit)
			}
			if d.LookupPeer(NoisePublicKey{7}) != nil {
				t.Fatal("invalid peer published")
			}
		}
		a, err := d.NewPeerWithBSELimit(NoisePublicKey{7}, HeaderCipherKey{}, 1200)
		if err != nil {
			t.Fatal(err)
		}
		b, err := d.NewPeerWithBSELimit(NoisePublicKey{8}, HeaderCipherKey{}, 1500)
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.NewPeer(NoisePublicKey{9})
		if err != nil {
			t.Fatal(err)
		}
		if a.keypairs.bseOuterLimit != 1200 || b.keypairs.bseOuterLimit != 1400 || c.keypairs.bseOuterLimit != 1400 {
			t.Fatal("per-peer ceiling isolation failed")
		}
		if a.bseSendCeiling.Load() != 1200 || b.bseSendCeiling.Load() != 1400 || c.bseSendCeiling.Load() != 1400 || d.bseSendCeiling.Load() != 1400 {
			t.Fatal("final send gate ceiling mismatch")
		}
		if d.peers.bseConfig.OuterMTU != 1400 || d.bseSendDomain.Load() != domain {
			t.Fatal("device profile or shared ledger changed")
		}
		if controlled && (a.bseScheduler.profile.Active.MaxOuterBytes != 1200 || a.bseScheduler.profile.Bulk.MaxOuterBytes != 1200 || b.bseScheduler.profile.Active.MaxOuterBytes != 1400) {
			t.Fatal("scheduler ceiling mismatch")
		}
		if _, err := d.NewPeerWithBSELimit(NoisePublicKey{7}, HeaderCipherKey{}, 1000); err == nil {
			t.Fatal("existing peer modified")
		}
		if a.keypairs.bseOuterLimit != 1200 {
			t.Fatal("failed replacement mutated peer")
		}
	}
}

func TestBSEPeerCeilingRejectsLegacy(t *testing.T) {
	d := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelSilent, "legacy"))
	defer d.Close()
	if _, err := d.NewPeerWithBSELimit(NoisePublicKey{7}, HeaderCipherKey{}, 1200); err == nil {
		t.Fatal("BSE limit accepted on legacy device")
	}
	if d.LookupPeer(NoisePublicKey{7}) != nil {
		t.Fatal("invalid legacy peer published")
	}
}
