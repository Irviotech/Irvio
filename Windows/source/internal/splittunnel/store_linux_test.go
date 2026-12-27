// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"os"
	"path/filepath"
	"testing"
)

func storeDirectory(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStoreRejectsSymlinkAndUnsafePermissions(t *testing.T) {
	for _, mode := range []string{"symlink", "permissions", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			dir := storeDirectory(t)
			file := filepath.Join(dir, Filename)
			data := []byte(`{"version":1,"enabled":true,"domains":["x.com"]}`)
			if mode == "permissions" {
				if err := os.WriteFile(file, data, 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				target := filepath.Join(dir, "target")
				if err := os.WriteFile(target, data, 0o600); err != nil {
					t.Fatal(err)
				}
				var err error
				if mode == "symlink" {
					err = os.Symlink(target, file)
				} else {
					err = os.Link(target, file)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if s, err := Open(dir); err == nil {
				s.Close()
				t.Fatal("unsafe file accepted")
			}
		})
	}
}
