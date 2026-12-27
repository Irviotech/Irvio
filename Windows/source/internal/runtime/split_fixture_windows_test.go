// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"github.com/Irviodotnet/Irvio/internal/winfile"
	"path/filepath"
	"testing"
)

func splitRuntimeTestDirectory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "split")
	dir, err := winfile.OpenDirectory(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}
