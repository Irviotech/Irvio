// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package privateaccess

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestInvitationHostAccessIsLocalPersistentAndPerRedeemer(t *testing.T) {
	for _, automatic := range []bool{true, false} {
		s, dir, host := fixture(t)
		a, b := identity(t), identity(t)
		now := time.Now()
		invite, err := s.CreateInvitationWithHostAccess(now, time.Hour, automatic, true)
		must(t, err)
		ordinary, err := s.CreateAccessInvitation(now, time.Hour)
		must(t, err)
		must(t, s.Close())
		s, err = Open(dir, host)
		must(t, err)
		must(t, s.Reserve(invite.ID, invite.Secret, a, now))
		if !automatic {
			if s.HostAccess(a) {
				t.Fatal("pending enrollment granted host access")
			}
			must(t, s.Approve(invite.ID, "friend", now))
		}
		must(t, s.Reserve(ordinary.ID, ordinary.Secret, b, now))
		if !s.HostAccess(a) || s.HostAccess(b) {
			t.Fatal("invitation permission leaked or was not applied")
		}
		if s.Reserve(invite.ID, invite.Secret, b, now) == nil {
			t.Fatal("host-access invitation reused")
		}
		must(t, s.SetHostAccess(a, false))
		repeat, err := s.CreateInvitationWithHostAccess(now, time.Hour, true, true)
		must(t, err)
		must(t, s.Reserve(repeat.ID, repeat.Secret, a, now))
		if s.HostAccess(a) {
			t.Fatal("repeat enrollment overrode explicit member denial")
		}
		must(t, s.Close())
	}
}

func TestHostAccessIsPerFriendAndPreservesInternet(t *testing.T) {
	s, dir, host := fixture(t)
	a, b, stranger := identity(t), identity(t), identity(t)
	grant(t, s, a)
	grant(t, s, b)
	p, err := NewPolicy(s)
	must(t, err)
	permit, err := p.Acquire(context.Background(), a)
	must(t, err)
	permit.Release()
	if s.HostAccess(a) || s.HostAccess(b) {
		t.Fatal("host access enabled by default")
	}
	must(t, p.SetHostAccess(context.Background(), a, true, func() error { return nil }))
	if !s.HostAccess(a) || s.HostAccess(b) || s.HostAccess(stranger) {
		t.Fatal("permission escaped friend scope")
	}
	if revision(t, p, a) != permit.Revision || permit.Context.Err() != nil {
		t.Fatal("host toggle invalidated Internet admission")
	}
	if err := s.SetHostAccess(stranger, true); !errors.Is(err, ErrDenied) {
		t.Fatalf("stranger: %v", err)
	}
	grant(t, s, a)
	if !s.HostAccess(a) {
		t.Fatal("repeat approval reset explicit permission")
	}
	p.Close()
	must(t, s.Close())
	s, err = Open(dir, host)
	must(t, err)
	defer s.Close()
	if !s.HostAccess(a) || s.HostAccess(b) {
		t.Fatal("permission did not persist per friend")
	}
	must(t, s.SetHostAccess(a, false))
	if s.HostAccess(a) {
		t.Fatal("permission survived disable")
	}
	state, err := s.Snapshot()
	must(t, err)
	if !state.Authorized(a) {
		t.Fatal("disable revoked Internet access")
	}
	must(t, s.SetHostAccess(a, true))
	must(t, s.Revoke(a))
	grant(t, s, a)
	if s.HostAccess(a) {
		t.Fatal("new admission inherited revoked host permission")
	}
}

func TestHostAccessApplyFailureDeniesPermission(t *testing.T) {
	s, _, _ := fixture(t)
	a := identity(t)
	grant(t, s, a)
	p, err := NewPolicy(s)
	must(t, err)
	defer p.Close()
	calls := 0
	err = p.SetHostAccess(context.Background(), a, true, func() error {
		calls++
		if calls == 1 {
			return errors.New("firewall failure")
		}
		if s.HostAccess(a) {
			t.Fatal("rollback retained permission")
		}
		return nil
	})
	if err == nil || calls != 2 || s.HostAccess(a) {
		t.Fatal("unsafe failed grant")
	}
}
