// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package killswitch

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"
)

const selectedGuardOwner = "IRVIO-SPLIT-GUARD-V1"

func selectedTableName(policy Policy) string {
	digest := sha256.Sum256([]byte(policy.TableName))
	return fmt.Sprintf("irvio_s_%x", digest[:4])
}

func selectedElements(addresses []netip.Addr) ([]nftables.SetElement, []nftables.SetElement, error) {
	if len(addresses) > 4096 {
		return nil, nil, ErrInvalidConfig
	}
	var v4, v6 []nftables.SetElement
	seen := make(map[netip.Addr]bool, len(addresses))
	for _, a := range addresses {
		if !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" {
			return nil, nil, ErrInvalidConfig
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		e := nftables.SetElement{Key: a.AsSlice()}
		if a.Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	return v4, v6, nil
}

func selectedSets(table *nftables.Table) (*nftables.Set, *nftables.Set) {
	return &nftables.Set{Table: table, Name: "dst4", KeyType: nftables.TypeIPAddr}, &nftables.Set{Table: table, Name: "dst6", KeyType: nftables.TypeIP6Addr}
}

func selectedRules(policy Policy, table *nftables.Table, chain *nftables.Chain, v4, v6 *nftables.Set) []*nftables.Rule {
	add := func(label string, e ...expr.Any) *nftables.Rule {
		if label != selectedGuardOwner {
			e = append(e[:len(e)-1], &expr.Counter{}, e[len(e)-1])
		}
		return &nftables.Rule{Table: table, Chain: chain, Exprs: e, UserData: userdata.AppendString(nil, userdata.TypeComment, label)}
	}
	rules := []*nftables.Rule{
		add(selectedGuardOwner, &expr.Counter{}),
		add("accept-underlay", &expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(policy.BypassMark)}, &expr.Verdict{Kind: expr.VerdictAccept}),
		add("accept-selected-tunnel", append(ifaceMatch(expr.MetaKeyOIFNAME, policy.TUNName), &expr.Verdict{Kind: expr.VerdictAccept})...),
	}
	for _, item := range []struct {
		family      byte
		offset, len uint32
		set         *nftables.Set
	}{{unix.NFPROTO_IPV4, 16, 4, v4}, {unix.NFPROTO_IPV6, 24, 16, v6}} {
		rules = append(rules, add("block-"+item.set.Name,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{item.family}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: item.offset, Len: item.len},
			&expr.Lookup{SourceRegister: 1, SetName: item.set.Name, SetID: item.set.ID}, &expr.Verdict{Kind: expr.VerdictDrop}))
	}
	return rules
}

func inspectSelectedTable(policy Policy) (*nftables.Table, *nftables.Set, *nftables.Set, error) {
	table, err := findTable(selectedTableName(policy))
	if err != nil {
		return nil, nil, nil, err
	}
	if table == nil {
		return nil, nil, nil, ErrNotProtected
	}
	conn := &nftables.Conn{}
	chains, err := conn.ListChains()
	if err != nil {
		return nil, nil, nil, err
	}
	var chain *nftables.Chain
	for _, c := range chains {
		if c.Table == nil || c.Table.Name != table.Name || c.Table.Family != table.Family {
			continue
		}
		if chain != nil || c.Name != "output" || c.Type != nftables.ChainTypeFilter || c.Hooknum == nil || *c.Hooknum != *nftables.ChainHookOutput || c.Priority == nil || *c.Priority != *nftables.ChainPriorityFilter || c.Policy == nil || *c.Policy != nftables.ChainPolicyAccept {
			return nil, nil, nil, ErrConflict
		}
		chain = c
	}
	if chain == nil {
		return nil, nil, nil, ErrConflict
	}
	rules, err := conn.GetRules(table, chain)
	if err != nil {
		return nil, nil, nil, err
	}
	want := []string{selectedGuardOwner, "accept-underlay", "accept-selected-tunnel", "block-dst4", "block-dst6"}
	if len(rules) != len(want) {
		return nil, nil, nil, ErrConflict
	}
	for i, r := range rules {
		label, ok := userdata.GetString(r.UserData, userdata.TypeComment)
		if !ok || label != want[i] {
			return nil, nil, nil, ErrConflict
		}
	}
	sets, err := conn.GetSets(table)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(sets) != 2 {
		return nil, nil, nil, ErrConflict
	}
	var v4, v6 *nftables.Set
	for _, s := range sets {
		switch {
		case s.Name == "dst4" && s.KeyType.Name == nftables.TypeIPAddr.Name && s.KeyType.Bytes == 4:
			v4 = s
		case s.Name == "dst6" && s.KeyType.Name == nftables.TypeIP6Addr.Name && s.KeyType.Bytes == 16:
			v6 = s
		default:
			return nil, nil, nil, ErrConflict
		}
	}
	if v4 == nil || v6 == nil {
		return nil, nil, nil, ErrConflict
	}
	return table, v4, v6, nil
}

func readSelectedGuard(policy Policy) ([]netip.Addr, error) {
	_, v4, v6, err := inspectSelectedTable(policy)
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	for _, set := range []*nftables.Set{v4, v6} {
		elements, err := (&nftables.Conn{}).GetSetElements(set)
		if err != nil {
			return nil, err
		}
		for _, e := range elements {
			a, ok := netip.AddrFromSlice(e.Key)
			if !ok || !a.IsGlobalUnicast() || a.Is4In6() {
				return nil, ErrConflict
			}
			addresses = append(addresses, a)
		}
	}
	if len(addresses) > 4096 {
		return nil, ErrConflict
	}
	return addresses, nil
}

func ensureSelectedGuard(policy Policy, addresses []netip.Addr) error {
	v4elements, v6elements, err := selectedElements(addresses)
	if err != nil {
		return err
	}
	table, err := findTable(selectedTableName(policy))
	if err != nil {
		return err
	}
	if table != nil {
		return updateSelectedGuard(policy, addresses)
	}
	conn := &nftables.Conn{}
	table = conn.CreateTable(&nftables.Table{Name: selectedTableName(policy), Family: nftables.TableFamilyINet})
	accept := nftables.ChainPolicyAccept
	chain := conn.AddChain(&nftables.Chain{Table: table, Name: "output", Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: &accept})
	v4, v6 := selectedSets(table)
	if err := conn.AddSet(v4, v4elements); err != nil {
		return err
	}
	if err := conn.AddSet(v6, v6elements); err != nil {
		return err
	}
	for _, r := range selectedRules(policy, table, chain, v4, v6) {
		conn.AddRule(r)
	}
	return conn.Flush()
}

func updateSelectedGuard(policy Policy, addresses []netip.Addr) error {
	previous, err := readSelectedGuard(policy)
	if err != nil {
		return err
	}
	union := append(slices.Clone(previous), addresses...)
	slices.SortFunc(union, func(a, b netip.Addr) int { return a.Compare(b) })
	union = slices.Compact(union)
	e4, e6, err := selectedElements(union)
	if err != nil {
		return err
	}
	_, v4, v6, err := inspectSelectedTable(policy)
	if err != nil {
		return err
	}
	conn := &nftables.Conn{}
	conn.FlushSet(v4)
	conn.FlushSet(v6)
	if err := conn.SetAddElements(v4, e4); err != nil {
		return err
	}
	if err := conn.SetAddElements(v6, e6); err != nil {
		return err
	}
	return conn.Flush()
}

func removeSelectedGuard(policy Policy) error {
	table, err := findTable(selectedTableName(policy))
	if err != nil || table == nil {
		return err
	}
	if _, _, _, err := inspectSelectedTable(policy); err != nil {
		return err
	}
	conn := &nftables.Conn{}
	conn.DelTable(table)
	return conn.Flush()
}

func (i *nftInstallation) UpdateSelectedDestinations(ctx context.Context, addresses []netip.Addr) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.removed || !i.policy.SelectedOnly {
		return ErrNotProtected
	}
	return updateSelectedGuard(i.policy, addresses)
}

func (c *Controller) UpdateSelectedDestinations(ctx context.Context, addresses []netip.Addr) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	installation := c.installation
	protected := c.state.Protected()
	c.mu.Unlock()
	updater, ok := installation.(interface {
		UpdateSelectedDestinations(context.Context, []netip.Addr) error
	})
	if !ok || !protected {
		return ErrNotProtected
	}
	return updater.UpdateSelectedDestinations(ctx, addresses)
}

// EnableSelected switches the owned table only after the caller has installed its DNS proxy.
func (c *Controller) EnableSelected(ctx context.Context, addresses []netip.Addr) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Protected() || c.installation == nil {
		return ErrNotProtected
	}
	policy := c.config.Policy
	policy.SelectedOnly = true
	backend := NFTBackend{SelectedDestinations: addresses}
	installation, _, err := backend.Ensure(ctx, policy)
	if err != nil {
		return err
	}
	kernel, err := installation.Snapshot(ctx)
	if err != nil {
		return err
	}
	if !kernel.Complete {
		return ErrConflict
	}
	c.config.Policy, c.config.Backend, c.installation, c.kernel = policy, backend, installation, kernel
	return nil
}
