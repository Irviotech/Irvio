// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"errors"
	"github.com/Irviodotnet/Irvio/internal/awg"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"testing"
)

type sessionPeerProbe struct {
	ceiling            int
	defaults, upstream int
	hp                 awg.HeaderProtectionKey
	err                error
}

func (p *sessionPeerProbe) AddPeer(awg.PeerConfig) error { p.defaults++; return p.err }
func (p *sessionPeerProbe) AddUpstreamPeer(peer awg.PeerConfig, hp awg.HeaderProtectionKey) error {
	p.ceiling = peer.BSEOuterMTU
	p.upstream++
	p.hp = hp
	return p.err
}

func TestM12ClientProfileHandoff(t *testing.T) {
	o, b := runtimeBSEFixture(t)
	local := awg.Config{Obfuscation: o, BSE: b}
	remote := local
	remote.Obfuscation.HeaderProtection = awg.HeaderProtectionKey{7}
	s := &m12ExitServices{}
	if err := s.configureProfile(remote); err != nil {
		t.Fatal(err)
	}
	offered, template, err := sessionOfferProfile(local)
	if err != nil || offered != s.template || template != s.template {
		t.Fatal("offer template mismatch", err)
	}
	answer := &irviov1.SessionAnswer{AwgProfileHash: append([]byte(nil), s.profile[:]...), BseProfile: &irviov1.BSEProfileAnswer{ReceiveOuterMtu: 1200, TemplateHash: append([]byte(nil), template[:]...)}}
	p, err := sessionAnswerProfile(local, answer, s.hp)
	if err != nil || p.HP != s.hp {
		t.Fatal("answer profile mismatch", err)
	}
	probe := &sessionPeerProbe{}
	if err := installSessionPeer(probe, awg.PeerConfig{}, p, local); err != nil || probe.upstream != 1 || probe.defaults != 0 || probe.hp != s.hp {
		t.Fatal("wrong installer", err)
	}
	if probe.ceiling != 1200 {
		t.Fatal("remote ceiling not installed", probe.ceiling)
	}
	for _, ceiling := range []uint32{0, 80, 65536} {
		answer.BseProfile.ReceiveOuterMtu = ceiling
		if _, err := sessionAnswerProfile(local, answer, s.hp); err == nil {
			t.Fatal("invalid ceiling accepted", ceiling)
		}
	}
	answer.BseProfile.ReceiveOuterMtu = 1200
	bad := p
	bad.Resolved[0] ^= 1
	if err := installSessionPeer(probe, awg.PeerConfig{}, bad, local); err == nil || probe.upstream != 1 {
		t.Fatal("invalid profile reached installer")
	}
	probe.err = errors.New("installation failed")
	if err := installSessionPeer(probe, awg.PeerConfig{}, p, local); !errors.Is(err, probe.err) || probe.defaults != 0 {
		t.Fatal("failure downgraded", err)
	}
	if _, err := sessionAnswerProfile(local, answer, awg.HeaderProtectionKey{8}); err == nil {
		t.Fatal("wrong decrypted HP accepted")
	}
	answer.BseProfile.TemplateHash = answer.BseProfile.TemplateHash[:31]
	if _, err := sessionAnswerProfile(local, answer, s.hp); err == nil {
		t.Fatal("short template accepted")
	}
	legacy := awg.Config{Obfuscation: DefaultProductionObfuscation()}
	hash, zero, err := sessionOfferProfile(legacy)
	if err != nil || zero != ([32]byte{}) {
		t.Fatal("legacy offer", err)
	}
	answer = &irviov1.SessionAnswer{AwgProfileHash: append([]byte(nil), hash[:]...)}
	p, err = sessionAnswerProfile(legacy, answer, awg.HeaderProtectionKey{})
	if err != nil || p != (sessionBSEProfile{}) {
		t.Fatal("legacy answer", err)
	}
	probe = &sessionPeerProbe{}
	if err := installSessionPeer(probe, awg.PeerConfig{}, p, legacy); err != nil || probe.defaults != 1 || probe.upstream != 0 {
		t.Fatal("legacy installer", err)
	}
	if _, err := sessionAnswerProfile(local, answer, s.hp); err == nil {
		t.Fatal("BSE accepted legacy answer")
	}
}
