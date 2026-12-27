// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package bseclock

import (
	"golang.org/x/sys/windows"
	"sync"
	"time"
	"unsafe"
)

var nativeClock = sync.OnceValues(func() (*counterClock, error) {
	dll := windows.NewLazySystemDLL("kernel32.dll")
	query := dll.NewProc("QueryPerformanceCounter")
	frequency := dll.NewProc("QueryPerformanceFrequency")
	if err := query.Find(); err != nil {
		return nil, err
	}
	if err := frequency.Find(); err != nil {
		return nil, err
	}
	var hz int64
	if ok, _, _ := frequency.Call(uintptr(unsafe.Pointer(&hz))); ok == 0 {
		return nil, ErrClock
	}
	return newCounterClock(hz, func() (int64, error) {
		var tick int64
		if ok, _, _ := query.Call(uintptr(unsafe.Pointer(&tick))); ok == 0 {
			return 0, ErrClock
		}
		return tick, nil
	})
})

// Now returns a private monotonic timestamp or an explicit error; there is no coarse fallback.
func Now() (time.Time, error) {
	c, err := nativeClock()
	if err != nil {
		return time.Time{}, err
	}
	return c.now()
}
