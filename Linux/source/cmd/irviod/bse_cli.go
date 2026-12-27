// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"fmt"
	"time"

	"github.com/Irviodotnet/Irvio/internal/awg"
	irvioruntime "github.com/Irviodotnet/Irvio/internal/runtime"
	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

// newProductBSE owns one egress budget across product Connect/Disconnect cycles.
func newProductBSE(enabled, tuning bool, capacity uint64, outerMTU int) (*awg.Config, error) {
	var config irvioruntime.ProductionConfig
	if err := configureExperimentalBSE(&config, true, enabled, tuning, capacity, outerMTU); err != nil {
		return nil, err
	}
	if config.BSE == nil {
		return nil, nil
	}
	return &awg.Config{Obfuscation: config.Obfuscation, BSE: config.BSE}, nil
}

// applyProductBSE snapshots settings without resetting the process-owned domain.
func applyProductBSE(config *irvioruntime.ProductionConfig, profile *awg.Config) error {
	if profile == nil {
		return nil
	}
	if config == nil || config.BSE != nil || profile.BSE == nil {
		return fmt.Errorf("invalid product BSE ownership")
	}
	if _, err := profile.BSETemplateHash(); err != nil {
		return err
	}
	copy := *profile.BSE
	config.Obfuscation, config.BSE = profile.Obfuscation, &copy
	return nil
}

// enableControlledBSEScheduler is a lab preset, not a measured background-traffic profile.
func enableControlledBSEScheduler(profile *awg.Config) error {
	if profile == nil || profile.BSE == nil || profile.BSE.ControlledScheduler || profile.BSE.Domain.TrafficFunded() {
		return fmt.Errorf("controlled BSE scheduler requires a fresh --bse2 profile")
	}
	candidate := *profile.BSE
	mode := bse.ModeProfile{MinSlots: 2, MaxSlots: 4,
		MinInterval: 100 * time.Microsecond, MaxInterval: 250 * time.Microsecond,
		MinOuterBytes: 128, MaxOuterBytes: uint32(candidate.OuterMTU)}
	candidate.ModePolicy = bse.ModePolicy{ActivityWindow: 100 * time.Millisecond, BulkQueueBytes: 16 * 1024}
	candidate.Schedule = bse.ScheduleProfile{Active: mode, Bulk: mode, MaxHold: time.Millisecond}
	candidate.ControlledScheduler = true
	resolved := *profile
	resolved.BSE = &candidate
	if _, err := resolved.BSETemplateHash(); err != nil {
		return fmt.Errorf("invalid controlled BSE scheduler: %w", err)
	}
	profile.BSE = &candidate
	return nil
}

// configureExperimentalBSE enables base framing only; autonomous cover needs separate path feedback.
func configureExperimentalBSE(config *irvioruntime.ProductionConfig, m12, enabled, tuning bool, capacity uint64, outerMTU int) error {
	if !enabled {
		if tuning {
			return fmt.Errorf("BSE tuning requires --bse2")
		}
		return nil
	}
	if config == nil || !m12 {
		return fmt.Errorf("--bse2 requires runtime and --rendezvous-v1; legacy fallback is forbidden")
	}
	if config.BSE != nil {
		return fmt.Errorf("BSE profile already configured")
	}
	var domain *bse.SendDomain
	var err error
	if capacity == 0 {
		domain, err = bse.NewTrafficFundedSendDomain()
	} else {
		domain, err = bse.NewHighResolutionSendDomain(capacity)
	}
	if err != nil {
		return fmt.Errorf("initialize BSE budget/clock (capacity override must be 1..1000000000000 bytes/second): %w", err)
	}
	caps, err := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	if err != nil {
		return err
	}
	profile := &awg.BSEConfig{Domain: domain, LocalRX: caps, OuterMTU: outerMTU}
	o := irvioruntime.DefaultProductionObfuscation()
	o.CookiePadding, o.TransportPadding = 16, 25
	o.SignaturePackets = [5]string{}
	if domain.TrafficFunded() {
		o.JunkPacketCount = 0
	}
	if _, err := (awg.Config{Obfuscation: o, BSE: profile}).BSETemplateHash(); err != nil {
		return fmt.Errorf("invalid experimental BSE profile: %w", err)
	}
	config.Obfuscation, config.BSE = o, profile
	return nil
}
