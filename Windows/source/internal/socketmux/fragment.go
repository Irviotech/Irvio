// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package socketmux

import "net"

// newFragmentPolicy is used only under the physical socket write mutex.
func newFragmentPolicy(conn *net.UDPConn, family AddressFamily) (func(bool) error, error) {
	original, set, enforced, err := fragmentSocketOption(conn, family)
	if err != nil {
		return nil, err
	}
	current := original
	return func(noFragment bool) error {
		value := original
		if noFragment {
			value = enforced
		}
		if value == current {
			return nil
		}
		if err := set(value); err != nil {
			return err
		}
		current = value
		return nil
	}, nil
}
