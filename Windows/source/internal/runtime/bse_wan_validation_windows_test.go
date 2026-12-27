// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"testing"
)

func TestBSEWANProbeOutputValidation(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(fmt.Sprint(allowed), func(t *testing.T) {
			fixture := func() []map[string]any {
				var rows []map[string]any
				for _, f := range []struct{ family, ip string }{{"4", "10.0.2.15"}, {"6", "fd42:4952:5649:4::1"}} {
					for _, p := range []struct{ network, port string }{{"tcp", "52061"}, {"udp", "52062"}, {"tcp", "53"}, {"udp", "53"}} {
						rows = append(rows, map[string]any{"event": "probe", "stage": "test", "network": p.network + f.family, "address": net.JoinHostPort(f.ip, p.port), "dns": p.port == "53", "ok": allowed, "sha256": fmt.Sprintf("%064x", len(rows)+1)})
					}
				}
				passed := 0
				if allowed {
					passed = 8
				}
				return append(rows, map[string]any{"event": "summary", "stage": "test", "total": 8, "passed": passed})
			}
			check := func(rows []map[string]any) error {
				var out bytes.Buffer
				for _, r := range rows {
					if err := json.NewEncoder(&out).Encode(r); err != nil {
						t.Fatal(err)
					}
				}
				return validateBSEWANProbeOutput(out.Bytes(), "test", allowed)
			}
			if err := check(fixture()); err != nil {
				t.Fatal(err)
			}
			cases := map[string]func([]map[string]any) []map[string]any{
				"missing-passed":    func(r []map[string]any) []map[string]any { delete(r[8], "passed"); return r },
				"missing-ok":        func(r []map[string]any) []map[string]any { delete(r[0], "ok"); return r },
				"missing-dns":       func(r []map[string]any) []map[string]any { delete(r[0], "dns"); return r },
				"wrong-dns":         func(r []map[string]any) []map[string]any { r[0]["dns"] = true; return r },
				"wrong-result":      func(r []map[string]any) []map[string]any { r[0]["ok"] = !allowed; return r },
				"wrong-address":     func(r []map[string]any) []map[string]any { r[0]["address"] = "10.0.2.99:52061"; return r },
				"wrong-family":      func(r []map[string]any) []map[string]any { r[0]["network"] = "tcp6"; return r },
				"duplicate-probe":   func(r []map[string]any) []map[string]any { r[1] = r[0]; return r },
				"duplicate-hash":    func(r []map[string]any) []map[string]any { r[1]["sha256"] = r[0]["sha256"]; return r },
				"invalid-hash":      func(r []map[string]any) []map[string]any { r[0]["sha256"] = fmt.Sprintf("%064s", "z"); return r },
				"wrong-stage":       func(r []map[string]any) []map[string]any { r[0]["stage"] = "other"; return r },
				"early-summary":     func(r []map[string]any) []map[string]any { r[0], r[8] = r[8], r[0]; return r },
				"duplicate-summary": func(r []map[string]any) []map[string]any { return append(r, r[8]) },
				"missing-summary":   func(r []map[string]any) []map[string]any { return r[:8] },
				"missing-probe":     func(r []map[string]any) []map[string]any { return r[1:] },
				"wrong-total":       func(r []map[string]any) []map[string]any { r[8]["total"] = 7; return r },
			}
			for name, mutate := range cases {
				t.Run(name, func(t *testing.T) {
					if err := check(mutate(fixture())); err == nil {
						t.Fatal("invalid matrix accepted")
					}
				})
			}
		})
	}
}
