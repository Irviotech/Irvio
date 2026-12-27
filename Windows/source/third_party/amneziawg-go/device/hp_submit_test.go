// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"testing"
	"time"
)

func TestUpstreamHPFinalSubmitRejectsRetired(t *testing.T) {
	bind := &bseBudgetBind{Bind: conn.NewDefaultBind()}
	endpoint, err := bind.ParseEndpoint("127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	d := &Device{}
	d.net.bind = bind
	p := &Peer{device: d}
	p.endpoint.val = endpoint
	profile := &upstreamHPProfile{owner: p, key: HeaderCipherKey{1}}
	p.upstreamHP.Store(profile)
	d.upstreamHP.owners[0] = profile
	profile.submit.Lock()
	result := make(chan error, 1)
	go func() { result <- p.SendBuffers([][]byte{{1}}) }()
	profile.retired.Store(true)
	profile.submit.Unlock()
	select {
	case err := <-result:
		if err != ErrUpstreamHP || bind.calls != 0 {
			t.Fatal("retired packet reached Bind", err, bind.calls)
		}
	case <-time.After(time.Second):
		t.Fatal("send fence deadlocked")
	}
	downstream := &Peer{device: d}
	downstream.endpoint.val = endpoint
	if err := downstream.SendBuffers([][]byte{{2}}); err != nil || bind.calls != 1 {
		t.Fatal("downstream affected", err)
	}
}

func TestUpstreamHPSubmitRetirementOrder(t *testing.T) {
	d := &Device{}
	p := &Peer{device: d}
	profile := &upstreamHPProfile{owner: p, key: HeaderCipherKey{1}}
	p.upstreamHP.Store(profile)
	d.upstreamHP.owners[0] = profile
	entered, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- p.withHPSubmit(func() error {
			close(entered)
			<-release
			if profile.retired.Load() {
				return ErrUpstreamHP
			}
			return nil
		})
	}()
	<-entered
	retired := make(chan struct{})
	go func() { d.peers.Lock(); d.retireUpstreamHP(p); d.peers.Unlock(); close(retired) }()
	close(release)
	if err := <-result; err != nil {
		t.Fatal("retired inside admitted submit", err)
	}
	select {
	case <-retired:
	case <-time.After(time.Second):
		t.Fatal("retirement deadlocked")
	}
	if err := p.withHPSubmit(func() error { t.Fatal("late submit ran"); return nil }); err != ErrUpstreamHP {
		t.Fatal(err)
	}
}
