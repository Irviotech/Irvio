// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package localapi

import (
	"context"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
	"testing"
	"time"
)

type splitControllerFixture struct {
	fakeController
	calls int
}

func (f *splitControllerFixture) SplitTunnel(context.Context, *localv1.SplitTunnelPolicy) (*localv1.SplitTunnelState, error) {
	f.calls++
	return &localv1.SplitTunnelState{Saved: &localv1.SplitTunnelPolicy{}}, nil
}

func TestSplitAPIStrictDispatch(t *testing.T) {
	f := &splitControllerFixture{}
	s := &Server{controller: f, config: ServerConfig{RequestTimeout: time.Second}}
	for _, request := range []*localv1.Request{
		{Method: localv1.Method_METHOD_SET_SPLIT_TUNNEL},
		{Method: localv1.Method_METHOD_GET_SPLIT_TUNNEL, SplitTunnelPolicy: &localv1.SplitTunnelPolicy{}},
		{Method: localv1.Method_METHOD_SET_SPLIT_TUNNEL, CountryCode: "NL", SplitTunnelPolicy: &localv1.SplitTunnelPolicy{}},
	} {
		if got := s.handleSplit(context.Background(), request); got.Code != localv1.ResultCode_RESULT_CODE_INVALID_ARGUMENT {
			t.Fatal(got)
		}
	}
	if f.calls != 0 {
		t.Fatal("invalid request reached settings")
	}
	for _, method := range []localv1.Method{localv1.Method_METHOD_GET_SPLIT_TUNNEL, localv1.Method_METHOD_SET_SPLIT_TUNNEL} {
		if requiredMinor(method) != 9 {
			t.Fatal("missing version gate")
		}
		request := &localv1.Request{Method: method}
		if method == localv1.Method_METHOD_SET_SPLIT_TUNNEL {
			request.SplitTunnelPolicy = &localv1.SplitTunnelPolicy{}
		}
		if got := s.handleSplit(context.Background(), request); got.Code != localv1.ResultCode_RESULT_CODE_OK {
			t.Fatal(got)
		}
	}
}
