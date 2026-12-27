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

type handshakeBudgetBind struct {
	conn.Bind
	sent chan byte
}

func (b *handshakeBudgetBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	b.sent <- bufs[0][0]
	return nil
}

func TestBSEHandshakeDeferredLifecycle(t *testing.T) {
	for _, response := range []bool{false, true} {
		for _, outcome := range []string{"send", "cancel", "stale", "stop"} {
			t.Run(map[bool]string{false: "init", true: "response"}[response]+"/"+outcome, func(t *testing.T) {
				bind := &handshakeBudgetBind{Bind: conn.NewDefaultBind(), sent: make(chan byte, 2)}
				ep, err := bind.ParseEndpoint("127.0.0.1:12345")
				if err != nil {
					t.Fatal(err)
				}
				d := &Device{log: NewLogger(LogLevelSilent, "")}
				d.net.bind = bind
				d.state.state.Store(uint32(deviceStateUp))
				p := &Peer{device: d}
				p.endpoint.val = ep
				p.isRunning.Store(true)
				p.handshake.state = handshakeInitiationCreated
				p.handshake.localIndex = 7
				p.keypairs.next.Store(&Keypair{localIndex: 7, created: time.Now()})
				domain, _ := bse.NewSendDomain(1000, time.Now())
				d.bseSendDomain.Store(domain)
				defer p.cancelBSEHandshake()
				packet := []byte{42}
				if err := p.sendBSEHandshake([][]byte{packet}, 7, response); err != nil {
					t.Fatal(err)
				}
				packet[0] = 99
				select {
				case <-bind.sent:
					t.Fatal("sent before refill")
				default:
				}
				switch outcome {
				case "cancel":
					p.cancelBSEHandshake()
				case "stop":
					p.isRunning.Store(false)
				case "stale":
					p.handshake.mutex.Lock()
					p.handshake.localIndex = 8
					p.handshake.mutex.Unlock()
					p.keypairs.Lock()
					p.keypairs.next.Store(nil)
					p.keypairs.Unlock()
				}
				select {
				case got := <-bind.sent:
					if outcome != "send" || got != 42 {
						t.Fatalf("unexpected submit: %s %d", outcome, got)
					}
				case <-time.After(400 * time.Millisecond):
					if outcome == "send" {
						t.Fatal("deferred handshake did not send")
					}
				}
				p.bseHandshake.Lock()
				pending := p.bseHandshake.pending != nil
				p.bseHandshake.Unlock()
				if pending {
					t.Fatal("pending handshake retained")
				}
			})
		}
	}
}
