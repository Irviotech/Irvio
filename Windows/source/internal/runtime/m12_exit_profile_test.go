// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/Irviodotnet/Irvio/internal/sessionestablish"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestM12ExitBSEProfile(t *testing.T) {
	o, b := runtimeBSEFixture(t)
	cfg := awg.Config{Obfuscation: o, BSE: b}
	s := &m12ExitServices{server: &ExitServer{}}
	if err := s.configureProfile(cfg); err != nil {
		t.Fatal(err)
	}
	full, _ := cfg.ProfileHash()
	template, _ := cfg.BSETemplateHash()
	if s.profile != full || s.template != template || s.hp != o.HeaderProtection || full == template {
		t.Fatal("profile separation")
	}
	offer := &irviov1.SessionOffer{AwgProfileHash: append([]byte(nil), template[:]...), BseProfile: &irviov1.BSEProfileOffer{TemplateHash: append([]byte(nil), template[:]...)}}
	if !s.acceptsProfile(offer) {
		t.Fatal("matching template rejected")
	}
	other := cfg
	other.Obfuscation.HeaderProtection = awg.HeaderProtectionKey{9}
	if err := s.configureProfile(other); err != nil {
		t.Fatal(err)
	}
	if s.profile == full || s.template != template || !s.acceptsProfile(offer) {
		t.Fatal("Exit HP incorrectly required in offer")
	}
	wrong := proto.Clone(offer).(*irviov1.SessionOffer)
	wrong.AwgProfileHash = append([]byte(nil), full[:]...)
	stripped := proto.Clone(offer).(*irviov1.SessionOffer)
	stripped.BseProfile = nil
	badTemplate := proto.Clone(offer).(*irviov1.SessionOffer)
	badTemplate.BseProfile = &irviov1.BSEProfileOffer{TemplateHash: make([]byte, 32)}
	for _, bad := range []*irviov1.SessionOffer{nil, wrong, stripped, badTemplate} {
		if s.acceptsProfile(bad) {
			t.Fatal("invalid profile accepted")
		}
		if _, err := (m12OfferProcessor{services: s}).ProcessOffer(context.Background(), sessionestablish.EndPeerContext{}, bad); err != ErrInvalidConfig {
			t.Fatal("profile rejection did not precede allocation", err)
		}
	}
	legacy := awg.Config{Obfuscation: DefaultProductionObfuscation()}
	if err := s.configureProfile(legacy); err != nil {
		t.Fatal(err)
	}
	if s.hp != (awg.HeaderProtectionKey{}) || s.template != ([32]byte{}) {
		t.Fatal("legacy retained BSE state")
	}
	offer.AwgProfileHash = append([]byte(nil), s.profile[:]...)
	if s.acceptsProfile(offer) {
		t.Fatal("unsolicited BSE in legacy")
	}
	offer.BseProfile = nil
	if !s.acceptsProfile(offer) {
		t.Fatal("legacy compatibility")
	}
}
