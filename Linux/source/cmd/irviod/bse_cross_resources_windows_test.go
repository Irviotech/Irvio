// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Resource samples are evidence, not an automatic assertion that no leaks exist.
func sampleBSEProductResources(t *testing.T, cycle int) {
	t.Helper()
	value := os.Getenv("IRVIO_BSE_RESOURCE_PID")
	if value == "" {
		return
	}
	pid, err := strconv.ParseUint(value, 10, 32)
	if err != nil || pid == 0 {
		t.Fatal("invalid lab daemon PID")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	path := make([]uint16, 32768)
	size := uint32(len(path))
	if err := windows.QueryFullProcessImageName(h, 0, &path[0], &size); err != nil {
		t.Fatal(err)
	}
	expected := os.Getenv("IRVIO_BSE_RESOURCE_EXE")
	if expected == "" || !strings.EqualFold(windows.UTF16ToString(path[:size]), expected) {
		t.Fatal("resource PID is not the configured lab daemon")
	}
	var handles uint32
	if ok, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount").Call(uintptr(h), uintptr(unsafe.Pointer(&handles))); ok == 0 {
		t.Fatal("GetProcessHandleCount", err)
	}
	var memory struct {
		Size, PageFaults                                                     uint32
		PeakWorkingSet, WorkingSet, PeakPagedPool, PagedPool                 uintptr
		PeakNonPagedPool, NonPagedPool, Pagefile, PeakPagefile, PrivateBytes uintptr
	}
	memory.Size = uint32(unsafe.Sizeof(memory))
	if ok, _, err := windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo").Call(uintptr(h), uintptr(unsafe.Pointer(&memory)), uintptr(memory.Size)); ok == 0 {
		t.Fatal("GetProcessMemoryInfo", err)
	}
	if handles == 0 || memory.WorkingSet == 0 {
		t.Fatal("empty native resource sample")
	}
	t.Logf("BSE_PRODUCT_RESOURCE cycle=%d pid=%d handles=%d working_set=%d private_bytes=%d", cycle, pid, handles, memory.WorkingSet, memory.PrivateBytes)
}

func TestBSEProductResourceSampler(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("IRVIO_BSE_RESOURCE_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("IRVIO_BSE_RESOURCE_EXE", path)
	sampleBSEProductResources(t, 0)
}
