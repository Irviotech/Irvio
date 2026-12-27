// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package socketmux

import (
	"golang.org/x/sys/unix"
	"net"
)

func fragmentSocketOption(conn *net.UDPConn, family AddressFamily) (int, func(int) error, int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, nil, 0, err
	}
	level, option := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER
	if family == IPv6 {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER
	}
	var original int
	var optionErr error
	err = raw.Control(func(fd uintptr) { original, optionErr = unix.GetsockoptInt(int(fd), level, option) })
	if err != nil {
		return 0, nil, 0, err
	}
	if optionErr != nil {
		return 0, nil, 0, optionErr
	}
	set := func(value int) error {
		var result error
		if err := raw.Control(func(fd uintptr) { result = unix.SetsockoptInt(int(fd), level, option, value) }); err != nil {
			return err
		}
		return result
	}
	return original, set, unix.IP_PMTUDISC_DO, nil
}
