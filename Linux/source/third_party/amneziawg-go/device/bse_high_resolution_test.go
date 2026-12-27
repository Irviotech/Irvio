// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"os"
	"testing"
)

func TestBSEHighResolutionStreamDeviceUDP(t *testing.T) {
	if os.Getenv("IRVIO_BSE_STREAM_STUDY") != "1" {
		t.Skip("opt-in stream study")
	}
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{highResolutionClock: true, scheduled: true, automatic: true, multiSlot: true, defaultHold: true, stream: true})
}

func TestBSEHighResolutionDeviceUDP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options bseUDPOptions
	}{
		{"framing", bseUDPOptions{handshakeFirst: true}},
		{"automatic", bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, defaultHold: true}},
		{"cover", bseUDPOptions{scheduled: true, automatic: true, required: true, cover: true}},
		{"idle", bseUDPOptions{scheduled: true, automatic: true, idle: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.options.highResolutionClock = true
			runBSEConfiguredDeviceUDP(t, tc.options)
		})
	}
}
