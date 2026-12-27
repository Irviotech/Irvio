// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import "sync/atomic"

// BSEReceiveStats counts authenticated input, not unauthenticated network traffic.
type BSEReceiveStats struct {
	ControlLocalDenied, ControlParamsUnusable                                      uint64
	Containers, DummyContainers, ParserErrors                                      uint64
	FullIPRecords, FragmentRecords, ControlRecords, RXCapsRecords, OptionalRecords uint64
	ReassemblyErrors, InvalidIPPackets, DisallowedSourcePackets                    uint64
	CapsAccepted, CapsRepeated, CapsConflict, CapsIgnored                          uint64
	ControlAccepted, ControlRejected                                               uint64
}

type bseReceiveCounters struct {
	controlLocalDenied, controlParamsUnusable             atomic.Uint64
	containers, dummy, parserErrors                       atomic.Uint64
	fullIP, fragment, control, caps, optional             atomic.Uint64
	reassemblyErrors, invalidIP, disallowedSource         atomic.Uint64
	capsAccepted, capsRepeated, capsConflict, capsIgnored atomic.Uint64
	controlAccepted, controlRejected                      atomic.Uint64
}

func (c *bseReceiveCounters) snapshot() BSEReceiveStats {
	return BSEReceiveStats{
		ControlLocalDenied: c.controlLocalDenied.Load(), ControlParamsUnusable: c.controlParamsUnusable.Load(),
		Containers: c.containers.Load(), DummyContainers: c.dummy.Load(), ParserErrors: c.parserErrors.Load(),
		FullIPRecords: c.fullIP.Load(), FragmentRecords: c.fragment.Load(), ControlRecords: c.control.Load(),
		RXCapsRecords: c.caps.Load(), OptionalRecords: c.optional.Load(), ReassemblyErrors: c.reassemblyErrors.Load(),
		InvalidIPPackets: c.invalidIP.Load(), DisallowedSourcePackets: c.disallowedSource.Load(),
		CapsAccepted: c.capsAccepted.Load(), CapsRepeated: c.capsRepeated.Load(), CapsConflict: c.capsConflict.Load(), CapsIgnored: c.capsIgnored.Load(),
		ControlAccepted: c.controlAccepted.Load(), ControlRejected: c.controlRejected.Load(),
	}
}
