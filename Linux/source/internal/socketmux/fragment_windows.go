// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package socketmux

import (
	"golang.org/x/sys/windows"
	"net"
)

func fragmentSocketOption(conn *net.UDPConn, family AddressFamily) (int, func(int) error, int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, nil, 0, err
	}
	level := windows.IPPROTO_IP
	if family == IPv6 {
		level = windows.IPPROTO_IPV6
	}
	const dontFragment = 14 // IP_DONTFRAGMENT / IPV6_DONTFRAG in Winsock.
	var original int
	var optionErr error
	err = raw.Control(func(fd uintptr) { original, optionErr = windows.GetsockoptInt(windows.Handle(fd), level, dontFragment) })
	if err != nil {
		return 0, nil, 0, err
	}
	if optionErr != nil {
		return 0, nil, 0, optionErr
	}
	set := func(value int) error {
		var result error
		if err := raw.Control(func(fd uintptr) { result = windows.SetsockoptInt(windows.Handle(fd), level, dontFragment, value) }); err != nil {
			return err
		}
		return result
	}
	return original, set, 1, nil
}
