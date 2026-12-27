// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEModeReceiveAdmission(t *testing.T) {
	for _, kind := range []string{"allowed", "denied", "dummy", "extension", "caps", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			p, key, ctx, caps := receiveFixture(t)
			controller, err := bse.NewModeController(bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024})
			if err != nil {
				t.Fatal(err)
			}
			p.bseMode.Store(controller)
			var records []bse.Record
			switch kind {
			case "allowed", "malformed":
				records = []bse.Record{{Type: bse.FullIP, Body: receiveIP(false, 1)}}
			case "denied":
				records = []bse.Record{{Type: bse.FullIP, Body: receiveIP(false, 2)}}
			case "extension":
				records = []bse.Record{{Type: 0xfe}}
			case "caps":
				records = []bse.Record{{Type: bse.RxCaps, Body: caps}}
			}
			if kind == "malformed" {
				records = append(records, bse.Record{Type: 0xfe})
			}
			wire := receiveWire(t, records...)
			if kind == "malformed" {
				wire[len(wire)-4] = 0x7e
			}
			_, _ = p.receiveBSE(key, ctx, wire, time.Now(), 0)
			s, err := controller.StateNow()
			if err != nil {
				t.Fatal(err)
			}
			want := bse.Idle
			if kind == "allowed" {
				want = bse.Active
			}
			if s.Mode != want || s.CanStart {
				t.Fatal("unsafe activity/readiness", s, want)
			}
		})
	}
}

func TestBSEModeKeyExpiryCancelsGrant(t *testing.T) {
	p, _ := bseLifecyclePeer(t)
	controller, _ := bse.NewModeController(bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024})
	p.bseMode.Store(controller)
	for _, event := range []bse.ActivityEvent{bse.PathConfirmed, bse.KeyReady, bse.UsefulRx} {
		if err := controller.ObserveNow(event); err != nil {
			t.Fatal(err)
		}
	}
	domain, _ := bse.NewSendDomain(100000, time.Now().Add(-time.Second))
	proposal, err := bse.SampleEpisode(bse.ScheduleProfile{Active: bse.ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: 100 * time.Millisecond, MaxInterval: 100 * time.Millisecond, MinOuterBytes: 100, MaxOuterBytes: 100}}, bse.Active, 100, 1500)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := domain.AdmitEpisode(proposal, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	state, err := controller.StateNow()
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.Attach(grant, state.Revision, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.ExpireCurrentKeypairs()
	if _, _, _, active := grant.Due(); active {
		t.Fatal("grant survived key expiry")
	}
	state, err = controller.StateNow()
	if err != nil || state.CanStart || state.EpisodeActive {
		t.Fatal(state, err)
	}
}
