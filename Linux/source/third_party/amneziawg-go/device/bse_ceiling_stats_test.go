// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"testing"
)

func TestBSESendCeilingDiagnostics(t *testing.T) {
	for _, address := range []string{"127.0.0.1:12345", "[::1]:12345"} {
		t.Run(address, func(t *testing.T) {
			bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
			ep, err := bind.ParseEndpoint(address)
			if err != nil {
				t.Fatal(err)
			}
			d := &Device{}
			d.net.bind = bind
			header := 28
			if ep.DstIP().Is6() {
				header = 48
			}
			d.bseSendCeiling.Store(int64(100 + header))
			peer := &Peer{device: d}
			peer.endpoint.val = ep
			peer.bseSendCeiling.Store(int64(100 + header))
			bad := [][]byte{make([]byte, 100), make([]byte, 101), make([]byte, 102)}
			if err := peer.SendBuffers(bad); err != bse.ErrPacketization {
				t.Fatal(err)
			}
			if got := d.BSEStats(); got.SendCeilingRejectedBatches != 1 || got.Submit.AttemptedDatagrams != 0 || got.BudgetRejectedServiceDatagrams != 0 || bind.calls != 0 {
				t.Fatal(got, bind.calls)
			}
			if err := d.sendBudgeted(bad, ep, nil); err != bse.ErrPacketization {
				t.Fatal(err)
			}
			if err := d.checkBSESendCeiling(128, bad, nil); err != bse.ErrPacketization {
				t.Fatal(err)
			}
			if err := d.checkBSESendCeiling(0, bad, nil); err != nil {
				t.Fatal(err)
			}
			if err := peer.SendBuffers([][]byte{make([]byte, 100)}); err != nil {
				t.Fatal(err)
			}
			if got := d.BSEStats(); got.SendCeilingRejectedBatches != 2 || bind.calls != 1 {
				t.Fatal(got, bind.calls)
			}
		})
	}
}
