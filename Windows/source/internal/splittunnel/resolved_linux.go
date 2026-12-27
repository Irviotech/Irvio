// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
)

const resolverLinkName = "irviodns0"
const resolverLinkOwner = "IRVIO-SPLIT-DNS-V1:"

// LinuxResolverLink survives TUN removal and daemon crash; explicit cleanup deletes its DNS settings.
type LinuxResolverLink struct {
	mu     sync.Mutex
	index  int
	owner  string
	closed bool
}

// OpenLinuxResolverLink adopts only the matching active session's dummy interface.
func OpenLinuxResolverLink(ctx context.Context, session string) (*LinuxResolverLink, error) {
	id, err := hex.DecodeString(session)
	if ctx == nil || err != nil || len(id) != 16 || hex.EncodeToString(id) != session {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	owner := resolverLinkOwner + session
	link, err := netlink.LinkByName(resolverLinkName)
	if err == nil {
		if link.Type() != "dummy" || link.Attrs().Alias != owner {
			return nil, ErrStale
		}
		if err := validateResolverAddress(link); err != nil {
			return nil, err
		}
		return &LinuxResolverLink{index: link.Attrs().Index, owner: owner}, nil
	}
	var absent netlink.LinkNotFoundError
	if !errors.As(err, &absent) {
		return nil, err
	}
	address, err := availableResolverAddress()
	if err != nil {
		return nil, err
	}
	dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: resolverLinkName, Alias: owner}}
	if err := netlink.LinkAdd(dummy); err != nil {
		return nil, err
	}
	rollback := func(cause error) (*LinuxResolverLink, error) { return nil, errors.Join(cause, netlink.LinkDel(dummy)) }
	if err := netlink.LinkSetAlias(dummy, owner); err != nil {
		return rollback(err)
	}
	prefix := &net.IPNet{IP: net.IP(address.AsSlice()), Mask: net.CIDRMask(32, 32)}
	if err := netlink.AddrAdd(dummy, &netlink.Addr{IPNet: prefix}); err != nil {
		return rollback(err)
	}
	if err := netlink.LinkSetUp(dummy); err != nil {
		return rollback(err)
	}
	return &LinuxResolverLink{index: dummy.Attrs().Index, owner: owner}, nil
}

func resolverCandidates() []netip.Addr {
	addresses := make([]netip.Addr, 16)
	for i := range addresses {
		addresses[i] = netip.AddrFrom4([4]byte{169, 254, byte(240 + i), 53})
	}
	return addresses
}

func availableResolverAddress() (netip.Addr, error) {
	addresses, err := netlink.AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return netip.Addr{}, err
	}
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, candidate := range resolverCandidates() {
		used := false
		for _, a := range addresses {
			if a.IPNet != nil && a.IPNet.Contains(candidate.AsSlice()) {
				used = true
				break
			}
		}
		for _, r := range routes {
			if r.Dst == nil {
				continue
			}
			ones, _ := r.Dst.Mask.Size()
			if ones > 0 && r.Dst.Contains(candidate.AsSlice()) {
				used = true
				break
			}
		}
		if !used {
			return candidate, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no non-conflicting link-local address for split DNS")
}

func validateResolverAddress(link netlink.Link) error {
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	if len(addresses) != 1 || addresses[0].IPNet == nil {
		return ErrStale
	}
	ones, bits := addresses[0].Mask.Size()
	if ones != 32 || bits != 32 {
		return ErrStale
	}
	for _, a := range resolverCandidates() {
		if addresses[0].IP.Equal(a.AsSlice()) {
			return nil
		}
	}
	return ErrStale
}

func (l *LinuxResolverLink) current() (netlink.Link, error) {
	link, err := netlink.LinkByIndex(l.index)
	if err != nil {
		return nil, err
	}
	if link.Type() != "dummy" || link.Attrs().Name != resolverLinkName || link.Attrs().Alias != l.owner {
		return nil, ErrStale
	}
	return link, validateResolverAddress(link)
}

func runResolved(ctx context.Context, args ...string) error {
	operation, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := exec.CommandContext(operation, "/usr/bin/resolvectl", args...).Run(); err != nil {
		return fmt.Errorf("split DNS %s: %w", args[0], err)
	}
	return nil
}

// Activate is called after both the loopback listener and upstream paths are ready.
func (l *LinuxResolverLink) Activate(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrStale
	}
	link, err := l.current()
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}
	for _, args := range [][]string{{"dns", resolverLinkName, "127.0.0.55"}, {"default-route", resolverLinkName, "no"}, {"domain", resolverLinkName, "~."}} {
		if err := runResolved(ctx, args...); err != nil {
			return err
		}
	}
	return runResolved(ctx, "flush-caches")
}

// Close restores host DNS routing by removing only the owner-marked interface.
func (l *LinuxResolverLink) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	link, err := l.current()
	if err != nil {
		var absent netlink.LinkNotFoundError
		if errors.As(err, &absent) {
			l.closed = true
			return nil
		}
		return err
	}
	if err := netlink.LinkDel(link); err != nil {
		return err
	}
	l.closed = true
	return runResolved(context.Background(), "flush-caches")
}
