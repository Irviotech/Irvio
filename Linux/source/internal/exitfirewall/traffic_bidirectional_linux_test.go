// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitfirewall

import (
	"github.com/Irviodotnet/Irvio/internal/safetypolicy"
	"github.com/Irviodotnet/Irvio/internal/trafficstats"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"testing"
)

func TestSharedTrafficCountsBothDirections(t *testing.T) {
	p, err := normalizePolicy(testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: p.TableName, Family: nftables.TableFamilyINet}
	sets, err := safetypolicy.AddLinuxPortSets(&nftables.Conn{}, table)
	if err != nil {
		t.Fatal(err)
	}
	rules := buildRules(p, table, &nftables.Chain{Name: inputChainName, Table: table}, &nftables.Chain{Name: forwardChainName, Table: table}, &nftables.Chain{Name: natChainName, Table: table}, sets)
	found := 0
	for _, rule := range rules {
		label := ruleLabel(rule)
		if label != "accept-hydra-wan" && label != "accept-wan-reply" {
			continue
		}
		refs := 0
		for _, e := range rule.Exprs {
			if ref, ok := e.(*expr.Objref); ok && ref.Name == trafficstats.CounterName {
				refs++
			}
		}
		if refs != 1 {
			t.Fatalf("%s has %d traffic references", label, refs)
		}
		found++
	}
	if found != 2 {
		t.Fatalf("missing forwarding counters: %d", found)
	}
}
