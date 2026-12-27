// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"fmt"
	"os"
	"runtime"
	"testing"
)

func TestBSESequentialResourceLifecycle(t *testing.T) {
	if os.Getenv("IRVIO_BSE_RESOURCE_STUDY") != "1" {
		t.Skip("set IRVIO_BSE_RESOURCE_STUDY=1 for bounded resource lifecycle study")
	}
	cycle := func(t *testing.T) {
		runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, defaultHold: true, highResolutionClock: true})
	}
	goroutineLeakCheck(t)
	baselineFD, stable := -1, 0
	for i := 0; i < 100 && stable < 20; i++ {
		if !t.Run(fmt.Sprintf("warmup-%02d", i+1), cycle) {
			return
		}
		runtime.GC()
		current := bseResourceCount(t)
		if current > baselineFD {
			baselineFD, stable = current, 0
		} else {
			stable++
		}
	}
	if stable < 20 {
		t.Fatal("OS resources did not stabilize within 100 warmup cycles")
	}
	baselineThreads, _ := runtime.ThreadCreateProfile(nil)
	t.Logf("BSE_RESOURCE baseline=%d runtime_threads=%d", baselineFD, baselineThreads)
	peakResources := baselineFD
	for i := 0; i < 100; i++ {
		if !t.Run(fmt.Sprintf("cycle-%02d", i+1), cycle) {
			return
		}
		runtime.GC()
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		fds := bseResourceCount(t)
		threads, _ := runtime.ThreadCreateProfile(nil)
		t.Logf("BSE_RESOURCE cycle=%d goroutines=%d runtime_threads=%d heap_alloc=%d heap_objects=%d os_resources=%d", i+1, runtime.NumGoroutine(), threads, mem.HeapAlloc, mem.HeapObjects, fds)
		if fds > peakResources {
			peakResources = fds
		}
	}
	if baselineFD >= 0 && peakResources > baselineFD {
		t.Fatalf("OS resources retained: baseline=%d peak=%d", baselineFD, peakResources)
	}
}
