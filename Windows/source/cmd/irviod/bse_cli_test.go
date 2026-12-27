// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/Irviodotnet/Irvio/internal/productprofile"
	"github.com/Irviodotnet/Irvio/internal/productruntime"
	irvioruntime "github.com/Irviodotnet/Irvio/internal/runtime"
)

func TestControlledBSESchedulerPreset(t *testing.T) {
	profile, err := newProductBSE(true, true, 1000000, 1400)
	if err != nil {
		t.Fatal(err)
	}
	before := profile.BSE
	wire, err := profile.BSETemplateHash()
	if err != nil {
		t.Fatal(err)
	}
	if err := enableControlledBSEScheduler(profile); err != nil {
		t.Fatal(err)
	}
	after := profile.BSE
	if before == after || before.ControlledScheduler || !after.ControlledScheduler || before.Domain != after.Domain {
		t.Fatal("scheduler mutated shared profile or replaced budget")
	}
	if after.ModePolicy.AllowIdle || after.Schedule.IdleBytesPerSecond != 0 || after.Schedule.MaxHold != time.Millisecond {
		t.Fatal("idle cover or excessive holding enabled")
	}
	if next, err := profile.BSETemplateHash(); err != nil || next != wire {
		t.Fatal("local scheduling changed wire profile", err)
	}
	var first, second irvioruntime.ProductionConfig
	if err := applyProductBSE(&first, profile); err != nil {
		t.Fatal(err)
	}
	if err := applyProductBSE(&second, profile); err != nil {
		t.Fatal(err)
	}
	if !first.BSE.ControlledScheduler || first.BSE == second.BSE || first.BSE.Domain != second.BSE.Domain {
		t.Fatal("runtime lost scheduler or shared budget")
	}
	if err := enableControlledBSEScheduler(profile); err == nil || profile.BSE != after {
		t.Fatal("duplicate configuration not rejected atomically")
	}
	for _, invalid := range []*awg.Config{nil, {}, {BSE: &awg.BSEConfig{}}} {
		if err := enableControlledBSEScheduler(invalid); err == nil {
			t.Fatal("missing framing accepted")
		}
	}
	bad := *before
	bad.OuterMTU = 1
	invalid := &awg.Config{Obfuscation: profile.Obfuscation, BSE: &bad}
	if err := enableControlledBSEScheduler(invalid); err == nil || invalid.BSE != &bad || bad.ControlledScheduler {
		t.Fatal("invalid candidate modified configuration")
	}
}

func TestProductBSEResolvedRuntime(t *testing.T) {
	profile, err := newProductBSE(true, true, 1000000, 1400)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []productruntime.Role{productruntime.Desktop, productruntime.Server} {
		directory := filepath.Join(t.TempDir(), "profile")
		if _, err := productprofile.Open(directory); err != nil {
			t.Fatal(err)
		}
		options := productOptions{role: role, dataDir: directory, experimentalBSE: profile}
		config, err := resolveProductDaemonWithHost(options,
			[]string{"/ip4/8.8.8.8/tcp/4000/p2p/12D3KooWMRgtTKXdcPTgVDrrevbP8EFLQXAeQEjrTiGkk6b3vn6k"}, "",
			[]netip.AddrPort{netip.MustParseAddrPort("8.8.8.8:3478")},
			productUnderlay{IfName: "lab-wan", Source: netip.MustParseAddr("192.0.2.17")},
			netip.MustParsePrefix("10.203.0.0/24"), netip.MustParsePrefix("10.203.0.1/24"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !config.M12.Enabled || !config.Exit || config.Production.BSE == nil || config.Production.BSE.Domain != profile.BSE.Domain || config.Production.BSE == profile.BSE {
			t.Fatal("resolved runtime lost BSE ownership or roles")
		}
	}
}

func TestProductBSELifetime(t *testing.T) {
	profile, err := newProductBSE(true, true, 1000000, 1400)
	if err != nil {
		t.Fatal(err)
	}
	var first, second irvioruntime.ProductionConfig
	if err := applyProductBSE(&first, profile); err != nil {
		t.Fatal(err)
	}
	if err := applyProductBSE(&second, profile); err != nil {
		t.Fatal(err)
	}
	if first.BSE == second.BSE || first.BSE == profile.BSE || first.BSE.Domain != second.BSE.Domain || first.BSE.Domain != profile.BSE.Domain {
		t.Fatal("profile alias or budget reset")
	}
	first.BSE.OuterMTU = 1
	if second.BSE.OuterMTU != 1400 || profile.BSE.OuterMTU != 1400 {
		t.Fatal("mutable configuration escaped runtime")
	}
	if err := applyProductBSE(&second, profile); err == nil {
		t.Fatal("live configuration overwritten")
	}
	legacy, err := newProductBSE(false, false, 0, 1400)
	if err != nil || legacy != nil {
		t.Fatal("legacy enabled", err)
	}
	if _, err := newProductBSE(false, true, 1000000, 1400); err == nil {
		t.Fatal("implicit activation")
	}
	if err := applyProductBSE(&irvioruntime.ProductionConfig{}, &awg.Config{}); err == nil {
		t.Fatal("missing BSE accepted")
	}
}

func TestExperimentalBSEConfiguration(t *testing.T) {
	legacy := irvioruntime.ProductionConfig{Obfuscation: irvioruntime.DefaultProductionObfuscation()}
	c := legacy
	if err := configureExperimentalBSE(&c, false, false, false, 0, 1400); err != nil || c.BSE != nil || c.Obfuscation != legacy.Obfuscation {
		t.Fatal("legacy changed", err)
	}
	for _, test := range []struct {
		name                          string
		runtime, m12, enabled, tuning bool
		capacity                      uint64
		mtu                           int
	}{
		{"no runtime", false, true, true, true, 1000000, 1400},
		{"no agreement", true, false, true, true, 1000000, 1400},
		{"implicit tuning", true, true, false, true, 1000000, 1400},
		{"overflow capacity", true, true, true, true, 1000000000001, 1400},
		{"small mtu", true, true, true, true, 1000000, 1},
		{"large mtu", true, true, true, true, 1000000, 65536},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := legacy
			p := &c
			if !test.runtime {
				p = nil
			}
			if err := configureExperimentalBSE(p, test.m12, test.enabled, test.tuning, test.capacity, test.mtu); err == nil {
				t.Fatal("invalid profile accepted")
			}
			if c.BSE != nil || c.Obfuscation != legacy.Obfuscation {
				t.Fatal("failure mutated configuration")
			}
		})
	}
	if err := configureExperimentalBSE(&c, true, true, true, 1000000, 1400); err != nil {
		t.Fatal(err)
	}
	if c.BSE == nil || c.BSE.Domain == nil || c.BSE.ControlledScheduler || c.BSE.OuterIPv6 || c.Obfuscation.HeaderProtection != (awg.HeaderProtectionKey{}) || c.Obfuscation.SignaturePackets != ([5]string{}) {
		t.Fatal("invalid base profile or premature HP")
	}
	a, err := (awg.Config{Obfuscation: c.Obfuscation, BSE: c.BSE}).BSETemplateHash()
	if err != nil {
		t.Fatal(err)
	}
	other := legacy
	if err := configureExperimentalBSE(&other, true, true, true, 2000000, 1500); err != nil {
		t.Fatal(err)
	}
	b, err := (awg.Config{Obfuscation: other.Obfuscation, BSE: other.BSE}).BSETemplateHash()
	if err != nil || a != b || c.BSE.Domain == other.BSE.Domain {
		t.Fatal("local capacity/MTU changed wire agreement or shared unrelated budget", err)
	}
	old := c.BSE
	if err := configureExperimentalBSE(&c, true, true, true, 1000000, 1400); err == nil || c.BSE != old {
		t.Fatal("budget reinitialized")
	}
}
