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

type bseBudgetBind struct {
	conn.Bind
	calls int
	err   error
}

func (b *bseBudgetBind) Send(bufs [][]byte, endpoint conn.Endpoint) error { b.calls++; return b.err }

func TestBSEBudgetSendGate(t *testing.T) {
	for _, address := range []string{"127.0.0.1:12345", "[::1]:12345"} {
		bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
		ep, err := bind.ParseEndpoint(address)
		if err != nil {
			t.Fatal(err)
		}
		device := &Device{}
		device.net.bind = bind
		domain, err := bse.NewSendDomain(1, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		device.bseSendDomain.Store(domain)
		peer := &Peer{device: device}
		peer.endpoint.val = ep
		if err := peer.SendBuffers([][]byte{make([]byte, 100)}); err == nil || bind.calls != 0 {
			t.Fatal("non-data path escaped gate")
		}
		credit := uint64(128)
		if ep.DstIP().Is6() {
			credit = 148
		}
		if err := peer.sendBuffersWithCredit([][]byte{make([]byte, 100)}, []uint64{credit}); err != nil || bind.calls != 1 {
			t.Fatal("outer accounting", err)
		}
		if err := peer.sendBuffersWithCredit([][]byte{make([]byte, 100)}, []uint64{credit - 1}); err == nil || bind.calls != 1 {
			t.Fatal("missing IP/UDP byte charge")
		}
		if err := peer.sendBuffersWithCredit([][]byte{make([]byte, 100)}, []uint64{credit, credit}); err == nil {
			t.Fatal("bad credit vector")
		}
		device.bseSendDomain.Store(nil)
		if err := peer.SendBuffers([][]byte{make([]byte, 100)}); err != nil || bind.calls != 2 {
			t.Fatal("legacy path changed")
		}
	}
}

func TestBSEBudgetDiagnosticsDistinguishAdmissionAndBind(t *testing.T) {
	bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
	ep, err := bind.ParseEndpoint("127.0.0.1:12345")
	if err != nil {
		t.Fatal(err)
	}
	d := &Device{}
	d.net.bind = bind
	domain, _ := bse.NewSendDomain(1, time.Now())
	d.bseSendDomain.Store(domain)
	bufs := [][]byte{make([]byte, 100)}
	d.sendBudgeted(bufs, ep, nil)
	d.sendBudgeted(bufs, ep, []uint64{127})
	if got := d.BSEStats(); got.BudgetRejectedServiceDatagrams != 1 || got.BudgetRejectedUsefulDatagrams != 1 {
		t.Fatal(got)
	}
	if err := d.sendBudgetedAdmitted(bufs, ep, []uint64{128}, func() error { return bse.ErrBudget }); err == nil {
		t.Fatal("service gate not called")
	}
	if got := d.BSEStats(); got.BudgetRejectedServiceDatagrams != 1 || got.BudgetRejectedUsefulDatagrams != 1 {
		t.Fatal("service denial counted as byte budget", got)
	}
	if err := d.sendBudgeted(bufs, ep, []uint64{128}); err != nil {
		t.Fatal(err)
	}
	if bind.calls != 1 {
		t.Fatal("admission bypassed", bind.calls)
	}
	bind.err = bse.ErrBudget
	if err := d.sendBudgeted(bufs, ep, []uint64{128}); err != bse.ErrBudget {
		t.Fatal(err)
	}
	if got := d.BSEStats(); got.BudgetRejectedServiceDatagrams != 1 || got.BudgetRejectedUsefulDatagrams != 1 {
		t.Fatal("Bind failure counted as admission", got)
	}
}
