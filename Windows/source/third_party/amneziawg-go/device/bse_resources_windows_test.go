// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func bseResourceCount(t *testing.T) int {
	t.Helper()
	var count uint32
	result, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount").Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&count)))
	if result == 0 {
		t.Fatal(err)
	}
	if count != bseLastHandleCount {
		bseLastHandleCount = count
		get := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")
		query := windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")
		types := map[string]int{}
		var flags uint32
		var buffer [4096]byte
		for h := uintptr(4); h < 0x10000; h += 4 {
			ok, _, _ := get.Call(h, uintptr(unsafe.Pointer(&flags)))
			if ok == 0 {
				continue
			}
			code, _, _ := query.Call(h, 2, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), 0)
			if code != 0 {
				types["unqueried"]++
				continue
			}
			name := (*windows.NTUnicodeString)(unsafe.Pointer(&buffer[0]))
			types[windows.UTF16ToString(unsafe.Slice(name.Buffer, int(name.Length)/2))]++
		}
		t.Logf("BSE_HANDLE_TYPES total=%d types=%v", count, types)
	}
	return int(count)
}

var bseLastHandleCount uint32
