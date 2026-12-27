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
)

func TestBSETrafficFundedDeviceClassification(t *testing.T) {
	bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
	ep, err := bind.ParseEndpoint("127.0.0.1:12345")
	if err != nil {
		t.Fatal(err)
	}
	d := &Device{}
	d.net.bind = bind
	domain, err := bse.NewTrafficFundedSendDomain()
	if err != nil {
		t.Fatal(err)
	}
	d.bseSendDomain.Store(domain)
	bufs := [][]byte{make([]byte, 1000)}
	send := func() error { return d.sendObservedBSE(bufs, ep, []uint64{1000}) }
	if err := d.sendBudgeted(bufs, ep, []uint64{1000}); err != nil {
		t.Fatal("handshake blocked", err)
	}
	if domain.TrafficState().UsefulBytes != 0 {
		t.Fatal("AWG service funds cover")
	}
	if err := d.sendBudgetedAdmittedWithSend(bufs, ep, []uint64{1000}, nil, send, true, false); err != nil {
		t.Fatal("data blocked", err)
	}
	state := domain.TrafficState()
	if state.UsefulBytes != 1000 || state.CreditHundredths != 5000 {
		t.Fatal(state)
	}
	if err := d.sendBudgetedAdmittedWithSend(bufs, ep, []uint64{0}, nil, send, true, true); !errors.Is(err, bse.ErrBudget) {
		t.Fatal("unfunded cover", err)
	}
	if domain.TrafficState() != state {
		t.Fatal("rejected cover changed accounting")
	}
	bind.err = errors.New("Bind failed")
	if err := d.sendBudgetedAdmittedWithSend(bufs, ep, []uint64{1000}, nil, send, true, false); !errors.Is(err, bind.err) {
		t.Fatal(err)
	}
	if domain.TrafficState().UsefulBytes != 1000 || domain.TrafficState().CreditHundredths != 0 {
		t.Fatal("failed submit minted credit")
	}
}
