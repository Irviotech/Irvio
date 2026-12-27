// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestBSELocalSendFailureStopsCover(t *testing.T) {
	for _, path := range []string{"service", "transport", "slot", "slot-replaced", "exit", "denied"} {
		t.Run(path, func(t *testing.T) {
			p, _ := bseLifecyclePeer(t)
			d := p.device
			d.tun.device = tuntest.NewChannelTUN().TUN()
			t.Cleanup(func() { _ = d.tun.device.Close() })
			d.PopulatePools()
			d.log = NewLogger(LogLevelSilent, "")
			var header UintRange
			header.FromUint32(404, 404)
			d.headers.transport.Store(header)
			d.state.state.Store(uint32(deviceStateUp))
			p.isRunning.Store(true)
			key := deriveBSEKey(t, p, true)
			failure := errors.New("local send failure")
			bind := &bseBudgetBind{Bind: conn.NewDefaultBind(), err: failure}
			d.net.bind = bind
			endpoint, err := bind.ParseEndpoint("127.0.0.1:4000")
			if err != nil {
				t.Fatal(err)
			}
			p.endpoint.val = endpoint
			domain, _ := bse.NewSendDomain(100000, time.Now().Add(-time.Second))
			d.bseSendDomain.Store(domain)
			controller, _ := bse.NewModeController(bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024})
			p.bseMode.Store(controller)
			for _, event := range []bse.ActivityEvent{bse.PathConfirmed, bse.KeyReady, bse.UsefulRx} {
				if err := controller.ObserveNow(event); err != nil {
					t.Fatal(err)
				}
			}
			proposal, err := bse.SampleEpisode(bse.ScheduleProfile{Active: bse.ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: time.Second, MaxInterval: time.Second, MinOuterBytes: 128, MaxOuterBytes: 128}}, bse.Active, 100, 1500)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := domain.AdmitEpisode(proposal, 0, 128)
			if err != nil {
				t.Fatal(err)
			}
			defer grant.Cancel()
			state, _ := controller.StateNow()
			if err := controller.AttachNow(grant, state.Revision); err != nil {
				t.Fatal(err)
			}
			switch path {
			case "service":
				err = p.SendBuffers([][]byte{make([]byte, 100)})
			case "transport":
				err = p.sendBSEBuffers(key, [][]byte{make([]byte, 100)}, nil, false, nil)
			case "denied":
				err = p.sendBuffersAdmitted([][]byte{make([]byte, 100)}, nil, func() error { return failure })
			case "slot", "slot-replaced":
				prepared, prepErr := p.prepareBSESlot(context.Background(), key, endpoint.DstToString(), bse.Slot{OuterBytes: 128}, [][]byte{receiveIP(false, 1)})
				if prepErr != nil {
					if prepared.Release != nil {
						prepared.Release()
					}
					t.Fatal(prepErr)
				}
				err = prepared.Send()
				if path == "slot-replaced" {
					replacement, _ := bse.NewModeController(bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024})
					for _, event := range []bse.ActivityEvent{bse.PathConfirmed, bse.KeyReady, bse.UsefulRx} {
						_ = replacement.ObserveNow(event)
					}
					p.bseMode.Store(replacement)
				}
				prepared.Release()
				if path == "slot-replaced" {
					s, e := p.bseMode.Load().StateNow()
					if e != nil || !s.CanStart {
						t.Fatal("old failure poisoned replacement", s, e)
					}
				}
			case "exit":
				err = p.sendBSEExit(context.Background(), key, endpoint.DstToString(), grant, [][]byte{receiveIP(false, 1)})
			}
			if !errors.Is(err, failure) {
				t.Fatal("did not reach intended rejection", err)
			}
			observed := d.BSEStats().Submit
			if path == "denied" {
				if observed != (BSESubmitStats{}) {
					t.Fatal("unsubmitted traffic counted", observed)
				}
			} else if observed.AttemptedDatagrams != 1 || observed.AttemptedOuterBytes == 0 || observed.FailedBatches != 1 || observed.AcceptedDatagrams != 0 || observed.AcceptedOuterBytes != 0 {
				t.Fatal("missing or double-counted failed submission", observed)
			}
			if (path == "slot" || path == "slot-replaced" || path == "exit") && observed.AttemptedCoreCredit == 0 {
				t.Fatal("useful submission lost credit", observed)
			}
			state, err = controller.StateNow()
			if err != nil {
				t.Fatal(err)
			}
			if path == "denied" {
				if bind.calls != 0 || !state.EpisodeActive {
					t.Fatal("admission denial treated as path failure", bind.calls, state)
				}
				return
			}
			if bind.calls != 1 || state.CanStart || state.EpisodeActive {
				t.Fatal("cover remained enabled", bind.calls, state)
			}
			if _, _, _, active := grant.Due(); active {
				t.Fatal("active reservation survived send failure")
			}
			bind.err = nil
			if err := p.SendBuffers([][]byte{make([]byte, 100)}); err != nil {
				t.Fatal("necessary traffic blocked", err)
			}
			state, err = controller.StateNow()
			if err != nil || state.CanStart {
				t.Fatal("successful UDP send falsely cleared congestion", state, err)
			}
			for _, event := range []bse.ActivityEvent{bse.KeyUnavailable, bse.PathUnconfirmed, bse.KeyReady, bse.PathConfirmed, bse.UsefulRx, bse.UsefulTx} {
				if err := controller.ObserveNow(event); err != nil {
					t.Fatal(err)
				}
				state, err = controller.StateNow()
				if err != nil || state.CanStart || state.EpisodeActive {
					t.Fatal("readiness/activity cleared congestion", event, state, err)
				}
			}
			if err := controller.SetQueueNow(2048); err != nil {
				t.Fatal(err)
			}
			if err := controller.ReconcileReadiness(true, true); err != nil {
				t.Fatal(err)
			}
			state, err = controller.StateNow()
			if err != nil || state.Mode != bse.Bulk || state.CanStart || state.EpisodeActive {
				t.Fatal("bulk readiness cleared congestion", state, err)
			}
			if err := controller.ObserveNow(bse.CongestionOff); err != nil {
				t.Fatal(err)
			}
			state, err = controller.StateNow()
			if err != nil || !state.CanStart {
				t.Fatal("trusted recovery failed", state, err)
			}
		})
	}
}
