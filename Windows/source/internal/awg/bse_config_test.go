// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/icesession"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

func bseProfileFixture(t *testing.T, ipv6 bool) *device.BSEConfig {
	t.Helper()
	domain, err := bse.NewSendDomain(1_000_000, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	local, err := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	return &device.BSEConfig{LocalRX: local, OuterMTU: 256, OuterIPv6: ipv6, Domain: domain}
}

func TestBSEThroughIRVIOBind(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			outer := netip.MustParseAddr(host)
			network := icesession.NetworkUDP4
			a, b := "10.90.1.1", "10.90.1.2"
			if outer.Is6() {
				network = icesession.NetworkUDP6
				a, b = "fd00::1", "fd00::2"
			}
			profile := bseProfileFixture(t, outer.Is6())
			pair := newAWGTestPairWithProfile(t, newDataMux(t, outer, false), newDataMux(t, outer, false), outer, outer, a, b, network, hpFixture(), profile)
			profile.OuterMTU = 1
			if pair.a.config.BSE.OuterMTU != 256 || pair.b.config.BSE.OuterMTU != 256 {
				t.Fatal("caller mutated live BSE configuration")
			}
			pair.establishHandshake(t)
			pair.sendBothDirections(t)
			packet := make([]byte, 200)
			copy(packet, innerPacket(pair.innerA, pair.innerB, 3))
			if pair.innerA.Is6() {
				binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
			} else {
				binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
			}
			sendInner(t, pair.tunA, pair.tunB, packet)
		})
	}
}

func TestBSEAdapterValidationAndProfile(t *testing.T) {
	config := Config{Obfuscation: hpFixture()}
	legacy, err := config.ProfileHash()
	if err != nil {
		t.Fatal(err)
	}
	want, err := ObfuscationProfileHash(config.Obfuscation)
	if err != nil || legacy != want {
		t.Fatal("legacy profile changed")
	}
	config.BSE = bseProfileFixture(t, false)
	enabled, err := config.ProfileHash()
	if err != nil || enabled == legacy {
		t.Fatal("required mode not bound")
	}
	config.BSE.OuterMTU = 1500
	other, err := config.ProfileHash()
	if err != nil || other != enabled {
		t.Fatal("local PMTU changed wire identity")
	}
	if err := config.validateBSEEndpoint(SelectedEndpoint{Address: netip.MustParseAddrPort("[::1]:1234")}); err == nil {
		t.Fatal("outer family mismatch accepted")
	}
	config.BSE.Domain = nil
	if err := config.validateBSE(); err == nil {
		t.Fatal("missing domain accepted")
	}
	config.BSE = bseProfileFixture(t, false)
	config.Obfuscation.HeaderProtection = HeaderProtectionKey{}
	if err := config.validateBSE(); err == nil {
		t.Fatal("missing HP accepted")
	}
}
