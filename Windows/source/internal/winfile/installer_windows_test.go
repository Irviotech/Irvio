// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package winfile

import (
	"golang.org/x/sys/windows"
	"path/filepath"
	"testing"
)

func TestInstallerStageHasSystemOwner(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated Windows test account")
	}
	path := filepath.Join(t.TempDir(), "stage")
	dir, err := CreateInstallerDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := validate(dir.handle, "S-1-5-18", true); err != nil {
		t.Fatal(err)
	}
	f, err := dir.OpenFile("script.ps1", true, true)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if other, err := CreateInstallerDirectory(path); err == nil {
		other.Close()
		t.Fatal("existing stage accepted")
	}
}
