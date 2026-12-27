// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"context"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func verifyBSECatalogRekeyUDP(t *testing.T, pair *testPair, a, b *Peer, profile BSEConfig) {
	t.Helper()
	oldA, oldB := a.keypairs.Current(), b.keypairs.Current()
	body := profile.LocalRX.Bytes()
	body[29] = 2
	caps, err := bse.ParseCapabilities(body)
	if err != nil {
		t.Fatal(err)
	}
	catalog, _ := caps.Catalog()
	policy, err := bse.NewCoverPolicy(catalog, 1000, []bse.CoverProfileLimit{{ID: 7, MaxDurationMS: 1000}}, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	alias := profile.Schedule
	alias.Active.MinSlots, alias.Active.MaxSlots = 1, 1
	alias.Active.MinOuterBytes, alias.Active.MaxOuterBytes = 232, 232
	policy, err = policy.WithSchedules([]bse.CoverSchedule{{ID: 7, Profile: alias}})
	if err != nil {
		t.Fatal(err)
	}
	// Trusted fixture staging affects only the next Noise keypair, not active snapshots.
	for _, p := range []*Peer{a, b} {
		p.keypairs.Lock()
		p.keypairs.bseLocal, p.keypairs.bseRequired, p.keypairs.bseCoverPolicy = caps, caps, policy
		p.keypairs.Unlock()
	}
	for _, key := range []*Keypair{oldA, oldB} {
		local, ok := key.bseCaps.Local()
		cat, found := local.Catalog()
		if !ok || !found || cat.Revision != 1 {
			t.Fatal("staged catalog changed active key snapshot")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for {
		if err := a.SendHandshakeInitiation(false); err != nil {
			t.Fatal(err)
		}
		ka, kb := a.keypairs.Current(), b.keypairs.Current()
		if ka != nil && kb != nil && ka != oldA && kb != oldB {
			ra, oka := ka.bseCaps.Remote()
			rb, okb := kb.bseCaps.Remote()
			ca, fa := ra.Catalog()
			cb, fb := rb.Catalog()
			if oka && okb && fa && fb && ca.Revision == 2 && cb.Revision == 2 {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("new Noise generation did not exchange revised RX_CAPS")
		case <-time.After(20 * time.Millisecond):
		}
	}
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
	for {
		state, err := b.bseMode.Load().StateNow()
		if err != nil {
			t.Fatal(err)
		}
		if !state.EpisodeActive {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("post-rekey useful schedule did not finish")
		case <-time.After(time.Millisecond):
		}
	}
	ka, kb := a.keypairs.Current(), b.keypairs.Current()
	if _, ok := kb.bseCaps.PeekHint(time.Now()); ok {
		t.Fatal("new generation inherited hint")
	}
	if _, err := ka.bseCaps.EncodeHint(profile.CoverPolicy, 7, 1000); err == nil {
		t.Fatal("old catalog binding accepted by new generation")
	}
	if err := a.sendBSECoverHint(ctx, oldA, profile.CoverPolicy, 7, 1000); err == nil {
		t.Fatal("old key sent hint after rekey")
	}
	if err := a.sendBSECoverHint(ctx, ka, policy, 7, 1000); err != nil {
		t.Fatal("revised catalog hint send", err)
	}
	for {
		if _, ok := kb.bseCaps.PeekHint(time.Now()); ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("new encrypted hint absent")
		case <-time.After(time.Millisecond):
		}
	}
	episode, err := kb.bseCaps.SampleCoverEpisodeNow(profile.Schedule, bse.Active, 100, 256)
	if err != nil || episode.Slots()[0].OuterBytes != 232 {
		t.Fatal("old alias semantics used after rekey", err)
	}
	if err := b.runBSESlots(ctx, kb, episode, nil); err != nil {
		t.Fatal("revised catalog episode", err)
	}
}
