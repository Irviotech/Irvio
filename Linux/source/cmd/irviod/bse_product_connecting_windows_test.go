// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func prepareBSEConnectingProbe(t *testing.T, parent context.Context, target string) {
	t.Helper()
	gate := os.Getenv("IRVIO_BSE_PRODUCT_WAN_CONNECTING")
	if gate == "" {
		return
	}
	if target == "" || os.Getenv("IRVIO_BSE_PRODUCT_WAN_RECOVERY") != "" || !regexp.MustCompile(`^C:\\IrvioBSELab\\wan-connecting-[0-9a-f]{32}$`).MatchString(gate) {
		t.Fatal("invalid connecting fixture")
	}
	if err := os.WriteFile(filepath.Join(gate, "ready"), []byte("enrolled-idle\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	for {
		if _, err := os.Stat(filepath.Join(gate, "paused")); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("connecting fixture pause deadline")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
