// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"context"
	"io"
	"net/netip"
	"reflect"
	"testing"
)

type windowsSelectedRoutesFake struct{ windowsRouteFake }

func (r windowsSelectedRoutesFake) EnsureSelected(context.Context, []netip.Addr) error {
	return r.x.step("selected-route")
}

type windowsSelectedRuntimeFake struct{ x *windowsRouteTrace }

func (r windowsSelectedRuntimeFake) Activate(context.Context, SelectedDestinationRoutes, InstallRequest) (io.Closer, error) {
	if err := r.x.step("selected-dns-ready"); err != nil {
		return nil, err
	}
	return selectedTestCloser(func() error { return r.x.step("selected-suspend") }), nil
}
func (r windowsSelectedRuntimeFake) Close() error { return nil }

func TestWindowsSelectedRoutesSkipFullRouteAndDNS(t *testing.T) {
	x := &windowsRouteTrace{}
	r, request := windowsRoutesFixture(x)
	r.routes = windowsSelectedRoutesFake{windowsRouteFake{x}}
	request.SelectedRouting = windowsSelectedRuntimeFake{x}
	control, err := r.activate(context.Background(), 77, request, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"control-grant", "control-route", "bind", "remove-control-route", "selected-route", "user-grant", "selected-dns-ready"}
	if !reflect.DeepEqual(x.events, want) {
		t.Fatal(x.events)
	}
	if err := closeInstalledClient(&installedClientDataPlane{control: control, routing: r}); err != nil {
		t.Fatal(err)
	}
	want = append(want, "release", "selected-suspend", "revoke", "close-dns", "close-routes")
	if !reflect.DeepEqual(x.events, want) {
		t.Fatal(x.events)
	}
}

func TestWindowsSelectedGlobalWrapperForwardsRoutes(t *testing.T) {
	x := &windowsRouteTrace{}
	r, request := windowsRoutesFixture(x)
	r.routes = &windowsExitOwnedRoutes{windowsSessionRoutes: windowsSelectedRoutesFake{windowsRouteFake{x}}}
	request.SelectedRouting = windowsSelectedRuntimeFake{x}
	if _, err := r.activate(context.Background(), 77, request, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"control-grant", "control-route", "bind", "remove-control-route", "selected-route", "user-grant", "selected-dns-ready"}
	if !reflect.DeepEqual(x.events, want) {
		t.Fatal(x.events)
	}
}
