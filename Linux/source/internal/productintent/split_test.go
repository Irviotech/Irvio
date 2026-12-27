// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package productintent

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestSplitIntentBinding(t *testing.T) {
	s := splitIntentFixture(t)
	id := strings.Repeat("ab", 16)
	if err := s.WantWithPolicy("NL", id); err != nil {
		t.Fatal(err)
	}
	state, present, err := s.Read()
	if err != nil || !present || state.Version != 3 || state.SplitSession != id || state.Country != "NL" {
		t.Fatal(state, present, err)
	}
	for _, bad := range []string{"bad", strings.Repeat("AB", 16), strings.Repeat("a", 31)} {
		if err := s.WantWithPolicy("NL", bad); err == nil {
			t.Fatal("bad policy ID accepted", bad)
		}
		after, _, _ := s.Read()
		if after != state {
			t.Fatal("invalid policy changed intent")
		}
	}
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	friend, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WantPrivateWithPolicy(friend, false, id); err != nil {
		t.Fatal(err)
	}
	state, present, err = s.Read()
	if err != nil || !present || state.Version != 3 || state.SplitSession != id || state.PrivateTarget != friend.String() || state.Country != "" {
		t.Fatal(state, present, err)
	}
	if err := s.WantPrivateWithPolicy("", true, id); err == nil {
		t.Fatal("sharing-only acquired client policy")
	}
	if err := s.BeginTeardown(); err != nil {
		t.Fatal(err)
	}
	state, _, err = s.Read()
	if err != nil || state.SplitSession != "" || !state.TeardownPending {
		t.Fatal(state, err)
	}
	if err := s.Want("DE"); err != nil {
		t.Fatal(err)
	}
	state, _, err = s.Read()
	if err != nil || state.Version != 1 || state.SplitSession != "" {
		t.Fatal(state, err)
	}
}

func TestSplitIntentVersionFence(t *testing.T) {
	id := strings.Repeat("ab", 16)
	for _, state := range []State{
		{Version: 1, ConnectIntent: true, Country: "NL", SplitSession: id},
		{Version: 2, ConnectIntent: true, Country: "NL", SplitSession: id},
		{Version: 3, ConnectIntent: true, Country: "NL"},
		{Version: 3, TeardownPending: true, SplitSession: id},
		{Version: 3, PrivateHosting: true, SplitSession: id},
	} {
		if state.valid() {
			t.Fatal(state)
		}
	}
}
