// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	MaxFileBytes   = 1 << 20
	MaxDomains     = 4096
	MaxPolicyBytes = 48 << 10
)

var (
	ErrInvalid  = errors.New("invalid split tunneling policy")
	ErrCapacity = errors.New("split tunneling capacity exceeded")
	ErrStale    = errors.New("split tunneling session is no longer current")
	ErrNotReady = errors.New("split tunneling transport is not ready")
)

// Policy is immutable; only validated canonical names cross the session boundary.
type Policy struct {
	enabled bool
	domains []string
	digest  string
}

func NewPolicy(enabled bool, domains []string) (Policy, error) {
	if len(domains) > MaxDomains {
		return Policy{}, ErrCapacity
	}
	set := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		name, err := NormalizeDomain(domain)
		if err != nil {
			return Policy{}, err
		}
		set[name] = struct{}{}
	}
	canonical := make([]string, 0, len(set))
	bytes := 0
	for name := range set {
		bytes += len(name) + 4
		if bytes > MaxPolicyBytes {
			return Policy{}, ErrCapacity
		}
		canonical = append(canonical, name)
	}
	if enabled && len(canonical) == 0 {
		return Policy{}, ErrInvalid
	}
	slices.Sort(canonical)
	material := "IRVIO-SPLIT-POLICY-V1\x00off\x00"
	if enabled {
		material = "IRVIO-SPLIT-POLICY-V1\x00on\x00"
	}
	digest := sha256.Sum256([]byte(material + strings.Join(canonical, "\x00")))
	return Policy{enabled: enabled, domains: canonical, digest: hex.EncodeToString(digest[:])}, nil
}

func ParseDomainList(data []byte) ([]string, error) {
	if len(data) > MaxFileBytes {
		return nil, ErrCapacity
	}
	if !utf8.Valid(data) {
		return nil, ErrInvalid
	}
	lines := strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n")
	domains := make([]string, 0)
	seen := make(map[string]bool)
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, err := NormalizeDomain(line)
		if err != nil {
			return nil, fmt.Errorf("domain list line %d: %w", i+1, err)
		}
		if !seen[name] {
			domains = append(domains, name)
			seen[name] = true
		}
		if len(domains) > MaxDomains {
			return nil, ErrCapacity
		}
	}
	p, err := NewPolicy(true, domains)
	return p.Domains(), err
}

func NormalizeDomain(value string) (string, error) {
	if len(value) > 1024 || !utf8.ValidString(value) {
		return "", ErrInvalid
	}
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	if strings.ContainsAny(value, "/\\:@*?#[]\x00") {
		return "", ErrInvalid
	}
	name, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", ErrInvalid
	}
	name = strings.ToLower(name)
	if len(name) > 253 || !strings.Contains(name, ".") {
		return "", ErrInvalid
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", ErrInvalid
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalid
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrInvalid
			}
		}
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(name); err != nil {
		return "", ErrInvalid
	}
	return name, nil
}

func (p Policy) Enabled() bool     { return p.enabled }
func (p Policy) Domains() []string { return slices.Clone(p.domains) }
func (p Policy) Digest() string    { return p.digest }

func (p Policy) Matches(name string) bool {
	if !p.enabled {
		return false
	}
	name, err := NormalizeDomain(name)
	if err != nil {
		return false
	}
	for {
		if _, ok := slices.BinarySearch(p.domains, name); ok {
			return true
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		name = rest
	}
}
