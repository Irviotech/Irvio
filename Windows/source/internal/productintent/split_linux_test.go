// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package productintent

import (
	"os"
	"path/filepath"
	"testing"
)

func splitIntentFixture(t *testing.T) Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return Store{Path: filepath.Join(dir, "session-state")}
}
