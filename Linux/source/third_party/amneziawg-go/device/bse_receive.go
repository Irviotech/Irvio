// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
)

// bseReceiveContext is immutable per key; reassembly is shared by its Device.
type bseReceiveContext struct {
	peerID, generation uint64
	maxInner           int
	reassembly         *bse.Reassembler
}

// receiveBSE requires completed AEAD/replay checks and returns owned TUN buffers.
func (peer *Peer) receiveBSE(key *Keypair, context bseReceiveContext, plaintext []byte, now time.Time, counter uint64) ([][]byte, error) {
	if key == nil || key.bseCaps == nil || context.peerID == 0 || context.generation == 0 || context.maxInner < 1 || context.maxInner > 65535 || context.reassembly == nil {
		return nil, bse.ErrContainer
	}
	peer.keypairs.RLock()
	defer peer.keypairs.RUnlock()
	key.bseReceiveMu.RLock()
	defer key.bseReceiveMu.RUnlock()
	if _, valid := key.bseCaps.Local(); !valid {
		return nil, bse.ErrContainer
	}
	container, err := bse.Parse(plaintext)
	stats := &peer.device.bseStats.receive
	if err != nil {
		stats.parserErrors.Add(1)
		return nil, err
	}
	stats.containers.Add(1)
	if len(container.Records) == 0 {
		stats.dummy.Add(1)
	}
	var packets [][]byte
	for _, record := range container.Records {
		var packet []byte
		switch record.Type {
		case bse.FullIP:
			stats.fullIP.Add(1)
			packet = record.Body
		case bse.Fragment:
			stats.fragment.Add(1)
			packet, err = context.reassembly.Add(context.peerID, context.generation, record.Body, now)
			if err != nil {
				stats.reassemblyErrors.Add(1)
			}
			if err != nil || packet == nil {
				continue
			}
		case bse.RxCaps:
			stats.caps.Add(1)
			result := bse.CapsIgnored
			if !container.CapsInvalid && peer.keypairs.current == key {
				result = key.bseCaps.Accept(record.Body)
			}
			switch result {
			case bse.CapsAccepted:
				peer.device.bseStats.recordAcceptedCaps(context, key.bseCaps)
				stats.capsAccepted.Add(1)
			case bse.CapsRepeated:
				stats.capsRepeated.Add(1)
			case bse.CapsConflict:
				stats.capsConflict.Add(1)
			default:
				stats.capsIgnored.Add(1)
			}
			continue
		case bse.Control:
			stats.control.Add(1)
			reason := "KEY_OR_COUNTER_STALE"
			if peer.keypairs.current == key {
				reason = key.bseCaps.AcceptHintStatus(record.Body, counter, now)
			}
			if reason == "" {
				stats.controlAccepted.Add(1)
			} else {
				stats.controlRejected.Add(1)
				switch reason {
				case "FEATURE_LOCAL_DENIED":
					stats.controlLocalDenied.Add(1)
				case "FEATURE_PARAMS_UNUSABLE":
					stats.controlParamsUnusable.Add(1)
				}
			}
			continue
		default:
			stats.optional.Add(1)
			// Optional records and advisory CONTROL do not create useful traffic.
			continue
		}
		source, err := bse.ValidateIP(packet, context.maxInner)
		if err != nil {
			stats.invalidIP.Add(1)
			continue
		}
		if peer.device.allowedips.Lookup(source.AsSlice()) != peer {
			stats.disallowedSource.Add(1)
			continue
		}
		buffer := make([]byte, MessageTransportOffsetContent+len(packet))
		copy(buffer[MessageTransportOffsetContent:], packet)
		packets = append(packets, buffer)
	}
	if len(packets) > 0 {
		peer.observeBSEMode(bse.UsefulRx)
	}
	return packets, nil
}
