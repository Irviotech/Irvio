// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package localapi

import (
	"github.com/Irviodotnet/Irvio/internal/geoipupdate"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type GeoIPController interface{ GeoIPUpdate(bool) geoipupdate.State }

func (s *Server) geoIPSupported() bool { _, ok := s.controller.(GeoIPController); return ok }
func (s *Server) handleGeoIP(request *localv1.Request) *localv1.Response {
	controller, ok := s.controller.(GeoIPController)
	if !ok {
		return response(localv1.ResultCode_RESULT_CODE_UNSUPPORTED, "GeoIP update is unavailable")
	}
	valid := len(request.ProtoReflect().GetUnknown()) == 0
	request.ProtoReflect().Range(func(f protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		if f.Number() != 1 {
			valid = false
		}
		return valid
	})
	if !valid {
		return response(localv1.ResultCode_RESULT_CODE_INVALID_ARGUMENT, "Invalid GeoIP update request")
	}
	start := request.Method == localv1.Method_METHOD_UPDATE_GEOIP
	state := controller.GeoIPUpdate(start)
	result := response(localv1.ResultCode_RESULT_CODE_OK, "")
	result.Accepted = start
	result.Payload = &localv1.Response_GeoipUpdateState{GeoipUpdateState: &localv1.GeoIPUpdateState{Running: state.Running, Completed: state.Completed, Error: state.Error}}
	return result
}
