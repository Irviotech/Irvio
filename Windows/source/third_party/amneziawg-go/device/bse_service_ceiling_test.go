// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"testing"
	"time"
)

func TestBSEPeerServiceCeiling(t *testing.T) {
	for _, address := range []string{"127.0.0.1:4000", "[::1]:4000"} {
		t.Run(address, func(t *testing.T) {
			bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
			endpoint, err := bind.ParseEndpoint(address)
			if err != nil {
				t.Fatal(err)
			}
			d := &Device{}
			d.net.bind = bind
			domain, err := bse.NewSendDomain(1000000, time.Now().Add(-time.Second))
			if err != nil {
				t.Fatal(err)
			}
			d.bseSendDomain.Store(domain)
			p := &Peer{device: d}
			p.endpoint.val = endpoint
			p.bseSendCeiling.Store(1200)
			header := 28
			if endpoint.DstIP().Is6() {
				header = 48
			}
			calls := 0
			if err := p.sendBuffersAdmitted([][]byte{make([]byte, 1), make([]byte, 1201-header)}, nil, func() error { calls++; return nil }); !errors.Is(err, bse.ErrPacketization) {
				t.Fatal("oversized batch accepted", err)
			}
			if bind.calls != 0 || calls != 0 || p.txBytes.Load() != 0 {
				t.Fatal("oversized batch had send/admission effects", bind.calls, calls)
			}
			if err := p.SendBuffers([][]byte{make([]byte, 1200-header)}); err != nil || bind.calls != 1 {
				t.Fatal("boundary packet rejected", err)
			}
			if err := p.sendBuffersWithCredit([][]byte{make([]byte, 1201-header)}, []uint64{1201}); !errors.Is(err, bse.ErrPacketization) {
				t.Fatal("credit bypassed ceiling", err)
			}
			other := &Peer{device: d}
			other.endpoint.val = endpoint
			other.bseSendCeiling.Store(1400)
			if err := other.SendBuffers([][]byte{make([]byte, 1300-header)}); err != nil || bind.calls != 2 {
				t.Fatal("peer limit leaked across peers", err)
			}
			d.bseSendCeiling.Store(1400)
			if err := d.sendBudgeted([][]byte{make([]byte, 1401-header)}, endpoint, nil); !errors.Is(err, bse.ErrPacketization) || bind.calls != 2 {
				t.Fatal("device service bypassed ceiling", err)
			}
			if err := d.sendBudgeted([][]byte{make([]byte, 1400-header)}, endpoint, nil); err != nil || bind.calls != 3 {
				t.Fatal("device boundary rejected", err)
			}
			d.bseSendDomain.Store(nil)
			d.bseSendCeiling.Store(0)
			legacy := &Peer{device: d}
			legacy.endpoint.val = endpoint
			if err := legacy.SendBuffers([][]byte{make([]byte, 1500)}); err != nil || bind.calls != 4 {
				t.Fatal("legacy changed", err)
			}
		})
	}
}
