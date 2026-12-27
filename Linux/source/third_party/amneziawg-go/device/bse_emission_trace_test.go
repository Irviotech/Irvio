// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type bseTraceEvent struct {
	Kind  string `json:"kind"`
	At    int64  `json:"unix_ns"`
	Due   int64  `json:"due_unix_ns,omitempty"`
	Bytes int    `json:"udp_payload_bytes,omitempty"`
	Hash  string `json:"ciphertext_sha256,omitempty"`
	Error string `json:"error,omitempty"`
}

type bseSlotTrace struct {
	mu     sync.Mutex
	events []bseTraceEvent
}

func (s *bseSlotTrace) record(e bseTraceEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) < 256 {
		s.events = append(s.events, e)
	}
}

type bseTraceBind struct {
	conn.Bind
	trace *bseSlotTrace
}

func (b *bseTraceBind) Send(packets [][]byte, ep conn.Endpoint) error {
	for _, p := range packets {
		b.trace.record(bseTraceEvent{Kind: "bind_attempt", At: time.Now().UnixNano(), Bytes: len(p), Hash: fmt.Sprintf("%x", sha256.Sum256(p))})
	}
	err := b.Bind.Send(packets, ep)
	e := bseTraceEvent{Kind: "bind_return", At: time.Now().UnixNano()}
	if err != nil {
		e.Error = err.Error()
	}
	b.trace.record(e)
	return err
}

func (s *bseSlotTrace) run(ctx context.Context, peer *Peer, key *Keypair, plan bse.Episode, packet []byte) error {
	grant, path, err := peer.admitBSEEpisode(key, plan, 0, 0)
	if err != nil {
		return err
	}
	defer grant.Cancel()
	_, _, due, ok := grant.Due()
	if !ok {
		return bse.ErrReservation
	}
	s.record(bseTraceEvent{Kind: "planned_slot", At: time.Now().UnixNano(), Due: due.UnixNano()})
	err = grant.Run(ctx, func(ctx context.Context, slot bse.Slot) (bse.PreparedSlot, error) {
		s.record(bseTraceEvent{Kind: "prepare", At: time.Now().UnixNano(), Due: due.UnixNano()})
		return peer.prepareBSESlot(ctx, key, path, slot, [][]byte{packet})
	})
	e := bseTraceEvent{Kind: "episode_return", At: time.Now().UnixNano(), Due: due.UnixNano()}
	if err != nil {
		e.Error = err.Error()
	}
	s.record(e)
	return err
}

func TestBSEEmissionTraceDeviceUDP(t *testing.T) {
	path := os.Getenv("IRVIO_BSE_EMISSION_TRACE")
	if path == "" {
		t.Skip("explicit isolated capture study only")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	trace := &bseSlotTrace{}
	t.Cleanup(func() {
		trace.mu.Lock()
		defer trace.mu.Unlock()
		if err := json.NewEncoder(f).Encode(trace.events); err != nil {
			t.Error(err)
		}
		if err := f.Close(); err != nil {
			t.Error(err)
		}
		if len(trace.events) >= 256 {
			t.Error("trace capacity reached; observation incomplete")
		}
	})
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, slotTrace: trace})
}
