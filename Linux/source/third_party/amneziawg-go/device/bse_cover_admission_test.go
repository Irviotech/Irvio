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
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func TestBSECoverHintAdmission(t *testing.T) {
	p, key := coverReceiveFixture(t)
	p.isRunning.Store(true)
	p.device.state.state.Store(uint32(deviceStateUp))
	domain, err := bse.NewSendDomain(100000, time.Now().Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	p.device.bseSendDomain.Store(domain)
	endpoint, err := conn.NewDefaultBind().ParseEndpoint("127.0.0.1:4000")
	if err != nil {
		t.Fatal(err)
	}
	p.SetEndpointFromPacket(endpoint)
	key.bseNoisePath = bseNoisePath{endpoint.DstToString(), p.endpoint.bseEpoch}
	key.bsePathConfirmed.Store(true)
	if !key.bseCaps.AcceptHint(coverRecord(0, 400).Body, 1, time.Now()) {
		t.Fatal("hint rejected")
	}
	profile := bse.ScheduleProfile{Active: bse.ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: 500 * time.Millisecond, MaxInterval: 500 * time.Millisecond, MinOuterBytes: 100, MaxOuterBytes: 100}}
	long, err := bse.SampleEpisode(profile, bse.Active, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if grant, _, err := p.admitBSEEpisode(key, long, 0, 0); err != bse.ErrSchedule || grant != nil {
		t.Fatal("hint deadline ignored", grant, err)
	}
	if _, ok := key.bseCaps.PeekHint(time.Now()); !ok {
		t.Fatal("failed admission consumed hint")
	}
	profile.Active.MinInterval, profile.Active.MaxInterval = time.Millisecond, time.Millisecond
	short, err := bse.SampleEpisode(profile, bse.Active, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	grant, _, err := p.admitBSEEpisode(key, short, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer grant.Cancel()
	if _, ok := key.bseCaps.PeekHint(time.Now()); ok {
		t.Fatal("successful admission did not consume hint")
	}
}
