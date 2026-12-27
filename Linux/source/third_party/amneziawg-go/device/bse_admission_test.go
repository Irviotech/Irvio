// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func TestBSEEpisodeAdmissionReadiness(t *testing.T) {
	d := &Device{}
	domain, _ := bse.NewSendDomain(100000, time.Now().Add(-time.Second))
	d.bseSendDomain.Store(domain)
	d.state.state.Store(uint32(deviceStateUp))
	p := &Peer{device: d}
	p.isRunning.Store(true)
	controller, _ := bse.NewModeController(bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024})
	p.bseMode.Store(controller)
	bind := conn.NewDefaultBind()
	endpoint, _ := bind.ParseEndpoint("127.0.0.1:4000")
	p.SetEndpointFromPacket(endpoint)
	local, _ := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	caps, _ := bse.NewKeyCapabilities(local)
	key := &Keypair{created: time.Now(), bseCaps: caps, bseNoisePath: bseNoisePath{endpoint.DstToString(), p.endpoint.bseEpoch}}
	p.keypairs.current = key
	key.bseReceive = &bseReceiveContext{peerID: 3, generation: 7}
	controller.SetQueue(100, time.Now())
	profile := bse.ScheduleProfile{Active: bse.ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: 200 * time.Millisecond, MaxInterval: 200 * time.Millisecond, MinOuterBytes: 100, MaxOuterBytes: 100}}
	proposal, err := bse.SampleEpisode(profile, bse.Active, 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	reject := func() {
		t.Helper()
		if grant, _, err := p.admitBSEEpisode(key, proposal, 0, 0); !errors.Is(err, bse.ErrSchedule) || grant != nil {
			t.Fatal("invalid admission", grant, err)
		}
	}
	reject()
	if d.BSEStats().LastEpisodeAdmission != (BSEEpisodeAdmission{}) {
		t.Fatal("rejection recorded as admission")
	}
	key.bsePathConfirmed.Store(true)
	grant, path, err := p.admitBSEEpisode(key, proposal, 0, 0)
	if err != nil || path != endpoint.DstToString() {
		t.Fatal("confirmed admission", path, err)
	}
	defer grant.Cancel()
	wantObservation := BSEEpisodeAdmission{PeerGeneration: 3, KeyGeneration: 7, EndpointEpoch: p.endpoint.bseEpoch, BudgetEpoch: grant.BudgetEpoch(), BudgetDomainID: domain.DiagnosticID()}
	if got := d.BSEStats().LastEpisodeAdmission; got != wantObservation {
		t.Fatal("wrong admission context", got, wantObservation)
	}
	state, _ := controller.StateNow()
	if !state.EpisodeActive || state.CanStart {
		t.Fatal("grant not attached", state)
	}
	reject()
	other, _ := bind.ParseEndpoint("127.0.0.1:4001")
	p.SetEndpointFromPacket(other)
	if _, _, _, active := grant.Due(); active {
		t.Fatal("roaming retained episode")
	}
	reject()
	p.SetEndpointFromPacket(endpoint)
	reject()
	if d.BSEStats().LastEpisodeAdmission != wantObservation {
		t.Fatal("roaming/rejection overwrote admitted context")
	}
	key.bseNoisePath.epoch = p.endpoint.bseEpoch
	key.sendNonce.Store(RejectAfterMessages)
	reject()
	key.sendNonce.Store(0)
	p.keypairs.current = nil
	reject()
	budget, err := domain.StateNow()
	if err != nil || budget.ReservedHundredths != 0 {
		t.Fatal("reservation leak", budget, err)
	}
	for i := 0; i < 100; i++ {
		p.SetEndpointFromPacket(endpoint)
		p.keypairs.current = key
		key.sendNonce.Store(0)
		key.bseNoisePath.epoch = p.endpoint.bseEpoch
		var admitted *bse.ReservedEpisode
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			admitted, _, _ = p.admitBSEEpisode(key, proposal, 0, 0)
		}()
		go func() {
			defer wg.Done()
			<-start
			p.SetEndpointFromPacket(other)
		}()
		close(start)
		wg.Wait()
		if admitted != nil {
			if _, _, _, active := admitted.Due(); active {
				t.Fatal("admission raced past roaming")
			}
		}
		budget, err = domain.StateNow()
		if err != nil || budget.ReservedHundredths != 0 {
			t.Fatal("raced reservation leak", budget, err)
		}
	}
}
