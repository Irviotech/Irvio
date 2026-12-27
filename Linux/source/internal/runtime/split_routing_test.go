// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"errors"
	"io"
	"reflect"
	"testing"
)

type selectedTestCloser func() error

func (f selectedTestCloser) Close() error { return f() }

type selectedRoutingStub struct{}

func (selectedRoutingStub) Activate(context.Context, SelectedDestinationRoutes, InstallRequest) (io.Closer, error) {
	return selectedTestCloser(func() error { return nil }), nil
}
func (selectedRoutingStub) Close() error { return nil }

func TestSelectedRoutingWrapperPreservesStage(t *testing.T) {
	selected := selectedRoutingStub{}
	stage := selectedTestCloser(func() error { return nil })
	called := false
	base := SessionInstallerFunc(func(ctx context.Context, r InstallRequest) (io.Closer, error) {
		called = true
		if r.SelectedRouting != selected {
			t.Fatal("selected policy not passed")
		}
		return stage, nil
	})
	wrapper, _, owner, err := wrapSelectedRouting(base, nil, selected)
	if err != nil || owner != selected {
		t.Fatal(owner, err)
	}
	got, err := wrapper.Install(context.Background(), InstallRequest{})
	if err != nil || got == nil || !called {
		t.Fatal(got, called, err)
	}
	if _, err := wrapper.Install(context.Background(), InstallRequest{SelectedRouting: selected}); err == nil {
		t.Fatal("nested override accepted")
	}
}

func TestSelectedRouteLeaseFencesBeforeRemoval(t *testing.T) {
	var steps []string
	fail := true
	r := &selectedRouteLease{
		selected: selectedTestCloser(func() error {
			steps = append(steps, "suspend")
			if fail {
				return errors.New("busy")
			}
			return nil
		}),
		routes: selectedTestCloser(func() error { steps = append(steps, "routes"); return nil }),
	}
	if err := r.Close(); err == nil || !reflect.DeepEqual(steps, []string{"suspend"}) {
		t.Fatal(steps, err)
	}
	fail = false
	if err := r.Close(); err != nil || !reflect.DeepEqual(steps, []string{"suspend", "suspend", "routes"}) {
		t.Fatal(steps, err)
	}
	if err := r.Close(); err != nil || len(steps) != 3 {
		t.Fatal(steps, err)
	}
}
