// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package runtime

import (
	"fmt"
	"net/netip"

	"github.com/Irviodotnet/Irvio/internal/awg"
	"github.com/Irviodotnet/Irvio/internal/networkstate"
	"github.com/Irviodotnet/Irvio/internal/transportgen"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

func limitBSEToGeneration(config awg.Config, generation *transportgen.Generation) (awg.Config, error) {
	if config.BSE == nil {
		return config, nil
	}
	if generation == nil {
		return awg.Config{}, ErrInvalidConfig
	}
	source := generation.BindPlan().IPv4
	if config.BSE.OuterIPv6 {
		source = generation.BindPlan().IPv6
	}
	return limitBSEToUnderlay(config, generation.Snapshot(), source)
}

// limitBSEToUnderlay applies known local ceilings, not an end-to-end PMTU estimate.
func limitBSEToUnderlay(config awg.Config, snapshot networkstate.Snapshot, source netip.Addr) (awg.Config, error) {
	if config.BSE == nil {
		return config, nil
	}
	profile, err := awg.SnapshotBSE(config.Obfuscation, config.BSE)
	if err != nil {
		return awg.Config{}, err
	}
	if !source.IsValid() || source.Is4In6() || source.IsUnspecified() || source.Is6() != profile.OuterIPv6 {
		return awg.Config{}, fmt.Errorf("BSE underlay source/family unavailable: %w", ErrInvalidConfig)
	}
	family := networkstate.FamilyIPv4
	if profile.OuterIPv6 {
		family = networkstate.FamilyIPv6
	}
	ceiling := profile.OuterMTU
	for _, link := range snapshot.Links {
		if !link.Up {
			continue
		}
		matches := false
		for _, prefix := range link.Addresses {
			matches = matches || prefix.Addr() == source
		}
		if !matches {
			continue
		}
		if link.MTU > 0 {
			ceiling = min(ceiling, link.MTU)
		}
		for _, route := range snapshot.Routes {
			if route.LinkIndex == link.Index && route.Family == family && route.MTU > 0 {
				ceiling = min(ceiling, route.MTU)
			}
		}
	}
	config.BSE = profile
	return limitBSEOuter(config, ceiling)
}

func limitBSEOuter(config awg.Config, ceiling int) (awg.Config, error) {
	if config.BSE == nil || ceiling <= 0 || ceiling > 65535 {
		return awg.Config{}, ErrInvalidConfig
	}
	copy := *config.BSE
	profile := &copy
	profile.OuterMTU = min(profile.OuterMTU, ceiling)
	ceiling = profile.OuterMTU
	if profile.ControlledScheduler {
		for _, mode := range []*bse.ModeProfile{&profile.Schedule.Active, &profile.Schedule.Bulk, &profile.Schedule.Idle} {
			if mode.MaxOuterBytes > uint32(ceiling) {
				mode.MaxOuterBytes = uint32(ceiling)
			}
		}
	}
	if err := profile.ValidateLocal(int(config.Obfuscation.TransportPadding)); err != nil {
		return awg.Config{}, fmt.Errorf("BSE local underlay ceiling %d cannot support configured profile: %w", ceiling, err)
	}
	config.BSE = profile
	return config, nil
}
