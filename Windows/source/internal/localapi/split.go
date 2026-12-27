// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package localapi

import (
	"context"
	"errors"

	"github.com/Irviodotnet/Irvio/internal/splittunnel"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type SplitController interface {
	SplitTunnel(context.Context, *localv1.SplitTunnelPolicy) (*localv1.SplitTunnelState, error)
}

func (s *Server) splitSupported() bool { _, ok := s.controller.(SplitController); return ok }

func (s *Server) handleSplit(parent context.Context, request *localv1.Request) *localv1.Response {
	controller, ok := s.controller.(SplitController)
	if !ok {
		return response(localv1.ResultCode_RESULT_CODE_UNSUPPORTED, "Split tunneling is unavailable")
	}
	valid := len(request.ProtoReflect().GetUnknown()) == 0
	set := request.Method == localv1.Method_METHOD_SET_SPLIT_TUNNEL
	request.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		if field.Number() != 1 && !(set && field.Number() == 18) {
			valid = false
		}
		return valid
	})
	if set && (request.SplitTunnelPolicy == nil || len(request.SplitTunnelPolicy.ProtoReflect().GetUnknown()) != 0) {
		valid = false
	}
	if !valid {
		return response(localv1.ResultCode_RESULT_CODE_INVALID_ARGUMENT, "Invalid split tunneling request")
	}
	ctx, cancel := context.WithTimeout(parent, s.config.RequestTimeout)
	defer cancel()
	state, err := controller.SplitTunnel(ctx, request.SplitTunnelPolicy)
	if err != nil {
		if errors.Is(err, splittunnel.ErrInvalid) || errors.Is(err, splittunnel.ErrCapacity) {
			return response(localv1.ResultCode_RESULT_CODE_INVALID_ARGUMENT, "Use a nonempty list of domain names, one per line (no URLs or IP addresses)")
		}
		return response(localv1.ResultCode_RESULT_CODE_NOT_READY, "Split tunneling settings are unavailable; retry after the current operation")
	}
	if state == nil || proto.Size(state) > MaxFrameSize-512 {
		return response(localv1.ResultCode_RESULT_CODE_INTERNAL, "Invalid split tunneling state")
	}
	result := response(localv1.ResultCode_RESULT_CODE_OK, "")
	result.Accepted = set
	result.Payload = &localv1.Response_SplitTunnelState{SplitTunnelState: state}
	return result
}
