// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package awg

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/icesession"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func enableTestScheduler(p *BSEConfig) {
	mode := bse.ModeProfile{MinSlots: 2, MaxSlots: 2, MinInterval: 4 * time.Millisecond, MaxInterval: 4 * time.Millisecond, MinOuterBytes: 256, MaxOuterBytes: 256}
	p.ModePolicy = bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024}
	p.Schedule = bse.ScheduleProfile{Active: mode, Bulk: mode, MaxHold: 8 * time.Millisecond}
	p.ControlledScheduler = true
}

func TestBSESchedulerSnapshotValidation(t *testing.T) {
	p := bseProfileFixture(t, false)
	before, err := (Config{Obfuscation: hpFixture(), BSE: p}).ProfileHash()
	if err != nil {
		t.Fatal(err)
	}
	enableTestScheduler(p)
	snapshot, err := SnapshotBSE(hpFixture(), p)
	if err != nil {
		t.Fatal(err)
	}
	after, err := (Config{Obfuscation: hpFixture(), BSE: snapshot}).ProfileHash()
	if err != nil || before != after {
		t.Fatal("local scheduler changed wire identity", err)
	}
	p.Schedule.Active.MaxSlots = 0
	if snapshot.Schedule.Active.MaxSlots != 2 || snapshot.Domain != p.Domain {
		t.Fatal("snapshot ownership/budget changed")
	}
	for _, kind := range []string{"profile", "uncontrolled", "mode", "idle", "mtu"} {
		bad := *snapshot
		switch kind {
		case "profile":
			bad.Schedule.Active.MaxSlots = 0
		case "uncontrolled":
			bad.ControlledScheduler = false
		case "mode":
			bad.ModePolicy = bse.ModePolicy{}
		case "idle":
			bad.Schedule.IdleBytesPerSecond = 1
		case "mtu":
			bad.OuterMTU = 128
		}
		if _, err := SnapshotBSE(hpFixture(), &bad); err == nil {
			t.Fatal("invalid runtime snapshot accepted", kind)
		}
	}
}

func TestBSEAutomaticThroughIRVIOBind(t *testing.T) {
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
			enableTestScheduler(profile)
			domain := profile.Domain
			pair := newAWGTestPairWithProfile(t, newDataMux(t, outer, false), newDataMux(t, outer, false), outer, outer, a, b, network, hpFixture(), profile)
			profile.Schedule = bse.ScheduleProfile{}
			profile.ControlledScheduler = false
			if !pair.a.config.BSE.ControlledScheduler || pair.a.config.BSE.Schedule.Active.MaxSlots != 2 {
				t.Fatal("caller mutated installed scheduler")
			}
			pair.establishHandshake(t)
			for direction := 0; direction < 2; direction++ {
				until := time.Now().Add(2 * time.Second)
				for {
					delay, err := domain.RetryDelayNow(10000)
					if err != nil {
						t.Fatal(err)
					}
					if delay == 0 {
						break
					}
					if time.Now().Add(delay).After(until) {
						t.Fatal("fixture budget unavailable")
					}
					time.Sleep(delay)
				}
				transport := pair.a
				if direction == 0 {
					sendInner(t, pair.tunA, pair.tunB, innerPacket(pair.innerA, pair.innerB, 1))
				} else {
					transport = pair.b
					sendInner(t, pair.tunB, pair.tunA, innerPacket(pair.innerB, pair.innerA, 2))
				}
				for {
					stats := transport.device.BSEStats()
					if stats.FailedSchedules != 0 || stats.BudgetRejectedUsefulDatagrams != 0 {
						t.Fatal("scheduler lost useful traffic", stats)
					}
					if stats.ScheduledBatches > 0 && stats.CompletedSchedules == stats.ScheduledBatches {
						break
					}
					if time.Now().After(until) {
						t.Fatal("IRVIO transport did not use automatic scheduling", stats)
					}
					time.Sleep(time.Millisecond)
				}
			}
			if err := pair.a.Close(); err != nil {
				t.Fatal(err)
			}
			if err := pair.b.Close(); err != nil {
				t.Fatal(err)
			}
			state, err := domain.StateNow()
			if err != nil || state.ReservedHundredths != 0 {
				t.Fatal("adapter cleanup retained reservation", state, err)
			}
		})
	}
}
