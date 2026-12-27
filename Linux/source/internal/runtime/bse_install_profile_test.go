// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"github.com/Irviodotnet/Irvio/internal/awg"
	"testing"
)

func TestBSEInstallProfileResolution(t *testing.T) {
	o, b := runtimeBSEFixture(t)
	local := awg.Config{Obfuscation: o, BSE: b}
	remote := local
	remote.Obfuscation.HeaderProtection = awg.HeaderProtectionKey{9}
	template, _ := remote.BSETemplateHash()
	final, _ := remote.ProfileHash()
	profile := sessionBSEProfile{HP: remote.Obfuscation.HeaderProtection, Template: template, Resolved: final}
	resolved, err := profile.resolve(local)
	if err != nil || resolved.Obfuscation.HeaderProtection != profile.HP || resolved.BSE == local.BSE || resolved.BSE.Domain != local.BSE.Domain {
		t.Fatal("session config resolution", err)
	}
	if local.Obfuscation.HeaderProtection != o.HeaderProtection {
		t.Fatal("mutated local Exit HP")
	}
	for i := 0; i < 4; i++ {
		bad := profile
		switch i {
		case 0:
			bad.HP = awg.HeaderProtectionKey{}
		case 1:
			bad.Template[0] ^= 1
		case 2:
			bad.Resolved[0] ^= 1
		case 3:
			bad.HP[0] ^= 1
		}
		if _, err := bad.resolve(local); err == nil {
			t.Fatal("invalid profile accepted", i)
		}
	}
	if _, err := (sessionBSEProfile{}).resolve(local); err == nil {
		t.Fatal("missing BSE silently downgraded")
	}
	legacy := awg.Config{Obfuscation: DefaultProductionObfuscation()}
	if _, err := profile.resolve(legacy); err == nil {
		t.Fatal("unexpected BSE on legacy")
	}
	if _, err := (sessionBSEProfile{}).resolve(legacy); err != nil {
		t.Fatal("legacy changed", err)
	}
	request := InstallRequest{BSEProfile: profile}
	current := &installedClientDataPlane{remotePeer: request.RemotePeer.String(), bseProfile: profile}
	if !sameLeasePath(current, request) {
		t.Fatal("equal profile not reusable")
	}
	request.BSEProfile.HP[0] ^= 1
	if sameLeasePath(current, request) {
		t.Fatal("changed HP reused stale Device")
	}
}
