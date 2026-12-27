// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func TestBSEDeferredServiceLifecycle(t *testing.T) {
	for _, outcome := range []string{"send", "cancel", "retired", "rekey", "expired", "stop", "roamed_caps", "returned_caps", "caps_cancel", "caps_retired", "caps_rekey", "caps_expired", "caps_stop"} {
		t.Run(outcome, func(t *testing.T) {
			isCaps := strings.HasPrefix(outcome, "caps_") || outcome == "roamed_caps" || outcome == "returned_caps"
			outcome = strings.TrimPrefix(outcome, "caps_")
			bind := &handshakeBudgetBind{Bind: conn.NewDefaultBind(), sent: make(chan byte, 2)}
			ep, err := bind.ParseEndpoint("127.0.0.1:12345")
			if err != nil {
				t.Fatal(err)
			}
			d := &Device{log: NewLogger(LogLevelSilent, "")}
			d.net.bind = bind
			d.state.state.Store(uint32(deviceStateUp))
			p := &Peer{device: d}
			p.timersInit()
			defer p.timersStop()
			p.endpoint.val = ep
			p.isRunning.Store(true)
			local, _ := bse.ParseCapabilities([]byte{1, 0, 0, 0})
			caps, _ := bse.NewKeyCapabilities(local)
			key := &Keypair{created: time.Now(), bseCaps: caps}
			p.keypairs.current = key
			if isCaps {
				p.endpoint.bseEpoch = 1
				key.bseNoisePath = bseNoisePath{ep.DstToString(), 1}
				key.bsePathConfirmed.Store(true)
			}
			domain, _ := bse.NewSendDomain(1000, time.Now())
			d.bseSendDomain.Store(domain)
			var admissions atomic.Int32
			admit := func() error { admissions.Add(1); return nil }
			bufs := [][]byte{{42}}
			err = p.sendBuffersAdmitted(bufs, nil, admit)
			if err == nil || admissions.Load() != 0 {
				t.Fatal("budget failure consumed service admission", err)
			}
			p.deferBSEService(key, bufs, admit, err, isCaps)
			defer p.cancelBSEService()
			bufs[0][0] = 99
			p.deferBSEService(key, bufs, admit, err, isCaps)
			switch outcome {
			case "roamed_caps", "returned_caps":
				other, _ := bind.ParseEndpoint("127.0.0.1:12346")
				p.SetEndpointFromPacket(other)
				if outcome == "returned_caps" {
					p.SetEndpointFromPacket(ep)
				}
			case "cancel":
				p.cancelBSEService()
			case "retired":
				key.bseReceiveMu.Lock()
				caps.Retire()
				key.bseReceiveMu.Unlock()
			case "rekey":
				p.keypairs.Lock()
				p.keypairs.current = nil
				p.keypairs.Unlock()
			case "expired":
				key.sendNonce.Store(RejectAfterMessages)
			case "stop":
				p.isRunning.Store(false)
			}
			select {
			case got := <-bind.sent:
				if outcome != "send" || got != 42 {
					t.Fatalf("unexpected submit: %s %d", outcome, got)
				}
			case <-time.After(400 * time.Millisecond):
				if outcome == "send" {
					t.Fatal("confirmation not sent")
				}
			}
			p.bseService.Lock()
			pending := p.bseService.pending != nil
			p.bseService.Unlock()
			if pending {
				t.Fatal("service retained")
			}
			want := int32(0)
			if outcome == "send" {
				want = 1
			}
			if admissions.Load() != want {
				t.Fatal("service gate count", admissions.Load())
			}
			stats := d.BSEStats().LocalCapsTX
			if isCaps {
				switch outcome {
				case "cancel":
					if stats.QueueCancelled != 1 {
						t.Fatal(stats)
					}
				case "retired", "expired":
					if stats.QueueKeyInvalid != 1 {
						t.Fatal(stats)
					}
				case "rekey":
					if stats.QueueReplaced != 1 {
						t.Fatal(stats)
					}
				case "stop":
					if stats.QueueStopped != 1 {
						t.Fatal(stats)
					}
				}
			} else if stats != (BSECapsTXStats{}) {
				t.Fatal("non-caps affected publication metrics", stats)
			}
		})
	}
}

func TestBSECapsQueueDeadlineDiagnostic(t *testing.T) {
	p := &Peer{device: &Device{}}
	s := &bseServiceSubmit{caps: true, deadline: time.Now().Add(-time.Second)}
	p.bseService.pending = s
	p.armBSEService(s, time.Millisecond)
	if p.bseService.pending != nil || p.device.BSEStats().LocalCapsTX.QueueDeadline != 1 {
		t.Fatal("deadline not observed")
	}
	p.cancelBSEService()
	if p.device.BSEStats().LocalCapsTX.QueueCancelled != 0 {
		t.Fatal("terminal item counted twice")
	}
}
