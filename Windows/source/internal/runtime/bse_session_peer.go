// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import "github.com/Irviodotnet/Irvio/internal/awg"

type sessionPeerInstaller interface {
	AddPeer(awg.PeerConfig) error
	AddUpstreamPeer(awg.PeerConfig, awg.HeaderProtectionKey) error
}

func installSessionPeer(transport sessionPeerInstaller, peer awg.PeerConfig, profile sessionBSEProfile, local awg.Config) error {
	if _, err := profile.resolve(local); err != nil {
		return err
	}
	if local.BSE != nil {
		peer.BSEOuterMTU = profile.RemoteOuterMTU
		return transport.AddUpstreamPeer(peer, profile.HP)
	}
	return transport.AddPeer(peer)
}
