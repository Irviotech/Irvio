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

func TestBSESubmitAccounting(t *testing.T) {
	for _, address := range []string{"127.0.0.1:12345", "[::1]:12345"} {
		bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
		ep, err := bind.ParseEndpoint(address)
		if err != nil {
			t.Fatal(err)
		}
		d := &Device{}
		d.net.bind = bind
		domain, _ := bse.NewSendDomain(1, time.Now())
		d.bseSendDomain.Store(domain)
		outer := uint64(128)
		if ep.DstIP().Is6() {
			outer = 148
		}
		bufs := [][]byte{make([]byte, 100)}
		if d.sendBudgeted(bufs, ep, nil) == nil {
			t.Fatal("expected budget rejection")
		}
		if d.BSEStats().Submit != (BSESubmitStats{}) {
			t.Fatal("rejection counted as Bind")
		}
		if err := d.sendBudgeted(bufs, ep, []uint64{outer}); err != nil {
			t.Fatal(err)
		}
		bind.err = errors.New("send failed")
		if d.sendBudgeted(bufs, ep, []uint64{outer}) != bind.err {
			t.Fatal("Bind error changed")
		}
		want := BSESubmitStats{AttemptedDatagrams: 2, AttemptedOuterBytes: 2 * outer, AttemptedCoreCredit: 2 * outer,
			AcceptedDatagrams: 1, AcceptedOuterBytes: outer, AcceptedCoreCredit: outer, FailedBatches: 1}
		if got := d.BSEStats().Submit; got != want {
			t.Fatalf("got %+v want %+v", got, want)
		}
		if got := d.BSEStats(); got.SubmitAWG != want || got.SubmitBSE != (BSESubmitStats{}) {
			t.Fatal("AWG path classification", got)
		}
		d.bseSendDomain.Store(nil)
		_ = d.sendBudgeted(bufs, ep, nil)
		if d.BSEStats().Submit != want {
			t.Fatal("legacy traffic counted")
		}
	}
}

func TestBSESubmitMechanismAttribution(t *testing.T) {
	for _, address := range []string{"127.0.0.1:12345", "[::1]:12345"} {
		bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
		ep, err := bind.ParseEndpoint(address)
		if err != nil {
			t.Fatal(err)
		}
		d := &Device{}
		d.net.bind = bind
		domain, _ := bse.NewSendDomain(1000, time.Now())
		d.bseSendDomain.Store(domain)
		before := domain.Observation()
		outer := uint64(128)
		if ep.DstIP().Is6() {
			outer = 148
		}
		buffers := [][]byte{make([]byte, 100)}
		if err := d.sendObservedAWG(buffers, ep, nil); err != nil {
			t.Fatal(err)
		}
		if err := d.sendObservedBSE(buffers, ep, []uint64{outer - 10}); err != nil {
			t.Fatal(err)
		}
		bind.err = errors.New("partial send possible")
		if err := d.sendObservedBSE(buffers, ep, []uint64{0}); err != bind.err {
			t.Fatal(err)
		}
		s := d.BSEStats()
		wantAWG := BSESubmitStats{AttemptedDatagrams: 1, AttemptedOuterBytes: outer, AcceptedDatagrams: 1, AcceptedOuterBytes: outer, AttemptedDefenseBytes: outer, AcceptedDefenseBytes: outer}
		wantBSE := BSESubmitStats{AttemptedDatagrams: 2, AttemptedOuterBytes: 2 * outer, AttemptedCoreCredit: outer - 10, AcceptedDatagrams: 1, AcceptedOuterBytes: outer, AcceptedCoreCredit: outer - 10, FailedBatches: 1, AttemptedDefenseBytes: outer + 10, AcceptedDefenseBytes: 10}
		if s.SubmitAWG != wantAWG || s.SubmitBSE != wantBSE || s.Submit.AttemptedDefenseBytes != 2*outer+10 || s.Submit.AcceptedDefenseBytes != outer+10 || s.Submit.AttemptedDatagrams != 3 || s.Submit.AcceptedDatagrams != 2 || s.Submit.FailedBatches != 1 {
			t.Fatal(s)
		}
		if before != domain.Observation() || bind.calls != 3 {
			t.Fatal("observer changed ledger or calls")
		}
	}
}

func TestBSESubmitCounterSaturates(t *testing.T) {
	var c bseSubmitCounters
	c.attemptedOuter.Store(^uint64(0) - 1)
	c.add(&c.attemptedOuter, 2)
	if s := c.snapshot(); !s.Overflow || s.AttemptedOuterBytes != ^uint64(0) {
		t.Fatal(s)
	}
}

func TestBSESubmitDefenseDoesNotNetAggregationSavings(t *testing.T) {
	for _, address := range []string{"127.0.0.1:12345", "[::1]:12345"} {
		bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
		ep, err := bind.ParseEndpoint(address)
		if err != nil {
			t.Fatal(err)
		}
		d := &Device{}
		d.net.bind = bind
		domain, _ := bse.NewSendDomain(1000000, time.Now())
		d.bseSendDomain.Store(domain)
		outer := uint64(128)
		if ep.DstIP().Is6() {
			outer = 148
		}
		buffers := [][]byte{make([]byte, 100), make([]byte, 100)}
		credits := []uint64{2 * outer, 0}
		if err := d.sendObservedBSE(buffers, ep, credits); err != nil {
			t.Fatal(err)
		}
		bind.err = errors.New("test send failure")
		if err := d.sendObservedBSE(buffers, ep, credits); err != bind.err {
			t.Fatal(err)
		}
		got := d.BSEStats().Submit
		if got.AttemptedOuterBytes != got.AttemptedCoreCredit || got.AttemptedDefenseBytes != 2*outer || got.AcceptedDefenseBytes != outer || got.FailedBatches != 1 {
			t.Fatal(got)
		}
	}
}
