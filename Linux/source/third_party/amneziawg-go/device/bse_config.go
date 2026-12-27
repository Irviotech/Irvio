// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"errors"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

var ErrBSEConfig = errors.New("invalid or live BSE Device configuration")

// BSEConfig enables required BSE/2 for this Device, without legacy fallback.
type BSEConfig struct {
	LocalRX             bse.Capabilities
	RequiredTxFeatures  bse.Capabilities
	CoverPolicy         bse.CoverPolicy
	OuterMTU            int
	OuterIPv6           bool
	Domain              *bse.SendDomain
	ModePolicy          bse.ModePolicy
	Schedule            bse.ScheduleProfile
	ControlledScheduler bool
}

// ValidateLocal is shared with the IRVIO resolver and does not sample an episode or mutate runtime state.
func (config BSEConfig) ValidateLocal(transportPadding int) error {
	if err := config.RequiredTxFeatures.ValidateRequired(); err != nil {
		return ErrBSEConfig
	}
	if config.Domain == nil || !config.LocalRX.Valid() {
		return ErrBSEConfig
	}
	if config.Domain.TrafficFunded() && (config.ControlledScheduler || config.ModePolicy != (bse.ModePolicy{}) || config.Schedule != (bse.ScheduleProfile{}) || config.CoverPolicy.HasSchedules()) {
		return ErrBSEConfig
	}
	if config.ModePolicy != (bse.ModePolicy{}) {
		if _, err := bse.NewModeController(config.ModePolicy); err != nil {
			return ErrBSEConfig
		}
	}
	if config.ControlledScheduler != (config.Schedule != (bse.ScheduleProfile{})) || config.ControlledScheduler && config.ModePolicy == (bse.ModePolicy{}) {
		return ErrBSEConfig
	}
	if config.ModePolicy.AllowIdle != (config.Schedule.IdleBytesPerSecond != 0) {
		return ErrBSEConfig
	}
	if config.CoverPolicy.HasSchedules() && !config.ControlledScheduler {
		return ErrBSEConfig
	}
	packetizer, err := bse.NewPacketizer(1, 1, config.OuterMTU, 65535, transportPadding, config.OuterIPv6)
	if err != nil {
		return ErrBSEConfig
	}
	if config.ControlledScheduler {
		if !config.ModePolicy.AllowIdle && config.Schedule.Idle != (bse.ModeProfile{}) {
			return ErrBSEConfig
		}
		dummy, _ := packetizer.Dummy()
		if err := config.CoverPolicy.ValidateSchedules(config.LocalRX, uint32(dummy.OuterBytes), uint32(config.OuterMTU), config.Schedule.IdleBytesPerSecond); err != nil {
			return ErrBSEConfig
		}
		if config.ModePolicy.AllowIdle {
			if config.Domain.IdleRate() != config.Schedule.IdleBytesPerSecond {
				return ErrBSEConfig
			}
			if err := bse.ValidateScheduleMode(config.Schedule, bse.Idle, uint32(dummy.OuterBytes), uint32(config.OuterMTU)); err != nil {
				return ErrBSEConfig
			}
		}
		for _, mode := range []bse.Mode{bse.Active, bse.Bulk} {
			if err := bse.ValidateScheduleMode(config.Schedule, mode, uint32(dummy.OuterBytes), uint32(config.OuterMTU)); err != nil {
				return ErrBSEConfig
			}
		}
	}
	return nil
}

// ConfigureBSE runs after AWG/HP configuration and before Device.Up.
func (device *Device) ConfigureBSE(config BSEConfig) error {
	device.state.Lock()
	defer device.state.Unlock()
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()
	if device.deviceState() != deviceStateDown {
		return ErrBSEConfig
	}
	if err := config.ValidateLocal(int(device.paddings.transport.Load())); err != nil {
		return err
	}
	device.headerProtection.RLock()
	hp := !device.headerProtection.key.IsZero()
	device.headerProtection.RUnlock()
	if !hp {
		return ErrBSEConfig
	}
	for _, padding := range []uint32{device.paddings.init.Load(), device.paddings.response.Load(), device.paddings.cookie.Load(), device.paddings.transport.Load()} {
		if padding < HeaderCipherNonceSize {
			return ErrBSEConfig
		}
	}
	device.peers.Lock()
	defer device.peers.Unlock()
	if device.peers.bseConfig != nil {
		return ErrBSEConfig
	}
	for _, peer := range device.peers.keyMap {
		peer.keypairs.RLock()
		busy := peer.isRunning.Load() || peer.keypairs.current != nil || peer.keypairs.previous != nil || peer.keypairs.next.Load() != nil || peer.keypairs.bseLocal.Valid()
		peer.keypairs.RUnlock()
		if busy {
			return ErrBSEConfig
		}
	}
	for _, peer := range device.peers.keyMap {
		peer.keypairs.Lock()
		peer.bseScheduler.profile = config.Schedule
		peer.keypairs.bseLocal = config.LocalRX
		peer.keypairs.bseRequired = config.RequiredTxFeatures
		peer.keypairs.bseCoverPolicy = config.CoverPolicy
		peer.keypairs.bseOuterLimit = config.OuterMTU
		peer.bseSendCeiling.Store(int64(config.OuterMTU))
		peer.keypairs.bseIPv6 = config.OuterIPv6
		peer.keypairs.Unlock()
		if config.ModePolicy != (bse.ModePolicy{}) {
			controller, _ := config.Domain.NewModeController(config.ModePolicy)
			peer.bseMode.Store(controller)
		}
	}
	device.peers.bseConfig = &config
	device.bseSendCeiling.Store(int64(config.OuterMTU))
	device.bseSendDomain.Store(config.Domain)
	return nil
}
