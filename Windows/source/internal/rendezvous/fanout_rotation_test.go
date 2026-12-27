// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"testing"
)

func TestFanoutRotationCoversBoundedInfrastructure(t *testing.T) {
	sampler := &FanoutSampler{local: "self"}
	servers := []peer.ID{"self", "requester", ""}
	for i := 0; i < MaxRendezvousCache; i++ {
		servers = append(servers, peer.ID(fmt.Sprint(i)))
	}
	seen := make(map[peer.ID]bool)
	for i := 0; i < (MaxRendezvousCache+MaxOwnerRoutes-1)/MaxOwnerRoutes; i++ {
		selected := sampler.selectServers(servers, "requester", "NL")
		if len(selected) > MaxOwnerRoutes {
			t.Fatal("fanout bound exceeded")
		}
		for _, id := range selected {
			seen[id] = true
		}
		_ = sampler.selectServers(servers, "requester", "DE")
	}
	if len(seen) != MaxRendezvousCache {
		t.Fatalf("only %d servers reached", len(seen))
	}
	if seen["self"] || seen["requester"] || seen[""] {
		t.Fatal("invalid target selected")
	}
}
