// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedBackendsMatchProduction(t *testing.T) {
	entries, err := support.ReadDir("support")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 7 {
		t.Fatal("unexpected backend set")
	}
	for _, entry := range entries {
		got, err := support.ReadFile("support/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("..", "..", "packaging", "windows", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("embedded backend drift: %s", entry.Name())
		}
	}
}

func TestCleanupRequiresCompletedSafeRemoval(t *testing.T) {
	receipt := strings.Index(backend, "$receipt.phase -cne 'completed'")
	services := strings.Index(backend, "Owned services still present; MSI cleanup refused")
	msi := strings.Index(backend, "$msi=Start-Process")
	if receipt < 0 || services < receipt || msi < services {
		t.Fatal("MSI cleanup bypasses safe removal gates")
	}
	if strings.Contains(backend, "Win32_Product") || strings.Contains(backend, "Remove-Item") {
		t.Fatal("unexpected broad removal or MSI repair enumeration")
	}
}
