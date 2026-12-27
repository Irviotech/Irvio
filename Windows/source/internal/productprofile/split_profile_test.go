// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package productprofile

import "testing"

func TestSplitPolicyProfileOwnership(t *testing.T) {
	for _, name := range []string{"split-tunnel-v1.json", ".split-tunnel-v1.lock", ".split-tunnel-v1-interrupted"} {
		if !knownProfileEntry(name) {
			t.Fatalf("split state cannot be deleted: %s", name)
		}
	}
	for _, name := range []string{"split-tunnel-v1.backup", "my-domain-list.txt", "split-tunnel-v2.json"} {
		if knownProfileEntry(name) {
			t.Fatalf("unrelated file claimed: %s", name)
		}
	}
}
