// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package localapi

import (
	"context"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
)

func (c *Client) SplitTunnel(ctx context.Context, policy *localv1.SplitTunnelPolicy) (*localv1.SplitTunnelState, error) {
	if c.hello == nil || c.hello.NegotiatedApiMinor < 9 || !c.hello.SplitTunnelSupported {
		return nil, &ResponseError{Code: localv1.ResultCode_RESULT_CODE_UNSUPPORTED, Message: "Split tunneling is unavailable"}
	}
	method := localv1.Method_METHOD_GET_SPLIT_TUNNEL
	if policy != nil {
		method = localv1.Method_METHOD_SET_SPLIT_TUNNEL
	}
	result, err := c.call(ctx, &localv1.Request{Method: method, SplitTunnelPolicy: policy})
	if err != nil {
		return nil, err
	}
	if result.GetSplitTunnelState() == nil {
		return nil, ErrUnexpectedMessage
	}
	return result.GetSplitTunnelState(), nil
}
