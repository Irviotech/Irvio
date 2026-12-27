// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitfirewall

import (
	"context"
	"fmt"
	"github.com/Irviodotnet/Irvio/internal/hostaccess"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"net/netip"
	"strings"
)

// SetHostAccess replaces exact authenticated lease sources atomically, including established TCP flows.
func (i *nftInstallation) SetHostAccess(ctx context.Context, host netip.Addr, clients []netip.Addr) error {
	if ctx == nil {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return ErrClosed
	}
	if !host.Is4() || !i.policy.ClientIPv4.Contains(host) || len(clients) > 4096 {
		return fmt.Errorf("invalid host access scope")
	}
	for _, client := range clients {
		if !client.Is4() || client == host || !i.policy.ClientIPv4.Contains(client) {
			return fmt.Errorf("invalid host access client")
		}
	}
	conn := &nftables.Conn{}
	chain := &nftables.Chain{Name: inputChainName, Table: i.table}
	rules, err := conn.GetRules(i.table, chain)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		label, _ := userdata.GetString(rule.UserData, userdata.TypeComment)
		if strings.HasPrefix(label, "private-host-") {
			if err := conn.DelRule(rule); err != nil {
				return err
			}
		}
	}
	for index, client := range clients {
		for _, port := range hostaccess.Ports() {
			e := ifaceMatch(expr.MetaKeyIIFNAME, i.tunName)
			e = append(e, addressMatch(netip.PrefixFrom(client, 32), true)...)
			e = append(e, addressMatch(netip.PrefixFrom(host, 32), false)...)
			e = append(e, tcpDestinationPortMatch(port)...)
			e = append(e, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept})
			r := &nftables.Rule{Table: i.table, Chain: chain, Exprs: e}
			r.UserData = userdata.AppendString(nil, userdata.TypeComment, fmt.Sprintf("private-host-%d-%d", index, port))
			conn.InsertRule(r)
		}
	}
	return conn.Flush()
}
