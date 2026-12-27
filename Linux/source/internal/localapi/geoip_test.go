// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package localapi

import (
	"github.com/Irviodotnet/Irvio/internal/geoipupdate"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
	"testing"
)

type geoIPFixture struct {
	fakeController
	calls int
}

func (f *geoIPFixture) GeoIPUpdate(start bool) geoipupdate.State {
	f.calls++
	return geoipupdate.State{Running: start}
}
func TestGeoIPAPIStrictDispatch(t *testing.T) {
	f := &geoIPFixture{}
	s := &Server{controller: f}
	bad := &localv1.Request{Method: localv1.Method_METHOD_UPDATE_GEOIP, CountryCode: "NL"}
	if r := s.handleGeoIP(bad); r.Code != localv1.ResultCode_RESULT_CODE_INVALID_ARGUMENT || f.calls != 0 {
		t.Fatal(r)
	}
	for _, method := range []localv1.Method{localv1.Method_METHOD_UPDATE_GEOIP, localv1.Method_METHOD_GET_GEOIP_UPDATE} {
		if requiredMinor(method) != 10 {
			t.Fatal("missing version gate")
		}
		r := s.handleGeoIP(&localv1.Request{Method: method})
		if r.Code != localv1.ResultCode_RESULT_CODE_OK || r.GetGeoipUpdateState() == nil {
			t.Fatal(r)
		}
	}
}
