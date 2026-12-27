// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func TestBSEReceiveRealUDP(t *testing.T) {
	runBSERealUDP(t, false)
}

func TestBSERealUDPWithBudget(t *testing.T) {
	runBSERealUDP(t, true)
}

func runBSERealUDP(t *testing.T, budgeted bool) {
	started := time.Now()
	domain, err := bse.NewSendDomain(1_000_000, started)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := domain.State(started)
	if err != nil || initial.TokenHundredths != 0 {
		t.Fatal("nonzero initial budget")
	}
	pair := genTestPair(t, true, "s4", "12")
	empty, err := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	for i := range pair {
		if budgeted {
			pair[i].dev.bseSendDomain.Store(domain)
		}
		peer := pair[i].dev.LookupPeer(pair[i^1].dev.staticIdentity.publicKey)
		peer.keypairs.Lock()
		peer.keypairs.bseLocal = empty
		peer.keypairs.bseOuterLimit = 256
		peer.keypairs.Unlock()
	}
	for i := range pair {
		for _, size := range []int{28, 200} {
			if budgeted {
				deadline := time.Now().Add(time.Second)
				for {
					delay, err := domain.RetryDelayNow(1024)
					if err != nil {
						t.Fatal(err)
					}
					if delay == 0 {
						break
					}
					if time.Now().Add(delay).After(deadline) {
						t.Fatal("fixture budget readiness timeout")
					}
					time.Sleep(delay)
				}
			}
			packet := make([]byte, size)
			packet[0], packet[12], packet[15], packet[16], packet[19] = 0x45, 1, byte(i+1), 1, byte((i^1)+1)
			binary.BigEndian.PutUint16(packet[2:4], uint16(size))
			select {
			case pair[i].tun.Outbound <- packet:
			case <-time.After(5 * time.Second):
				t.Fatal("TUN send timeout")
			}
			select {
			case got := <-pair[i^1].tun.Inbound:
				if !bytes.Equal(got, packet) {
					t.Fatal("TUN BSE payload changed")
				}
			case <-time.After(15 * time.Second):
				state, _ := domain.StateNow()
				t.Fatal("TUN BSE packet timeout", i, size, pair[i].dev.BSEStats(), state)
			}
		}
	}
	t.Logf("budgeted=%t elapsed=%s", budgeted, time.Since(started))
}
