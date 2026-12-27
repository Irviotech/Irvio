// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseAndMatch(t *testing.T) {
	domains, err := ParseDomainList([]byte("\ufeffYouTube.com\r\n\n  youtube.com. \nпример.рф\nx.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"x.com", "xn--e1afmkfd.xn--p1ai", "youtube.com"}
	if !reflect.DeepEqual(domains, want) {
		t.Fatalf("%v", domains)
	}
	p, err := NewPolicy(true, domains)
	if err != nil {
		t.Fatal(err)
	}
	domains[0] = "attacker.com"
	copy := p.Domains()
	copy[0] = "attacker.com"
	for _, name := range []string{"x.com", "video.YouTube.com.", "пример.рф"} {
		if !p.Matches(name) {
			t.Errorf("did not match %q", name)
		}
	}
	for _, name := range []string{"notyoutube.com", "youtube.com.evil.net", "evil.net", "com"} {
		if p.Matches(name) {
			t.Errorf("matched %q", name)
		}
	}
}

func TestRejectInvalidLists(t *testing.T) {
	for _, input := range []string{"", "\n", "https://x.com", "x.com/path", "x.com:443", "*.x.com", "1.1.1.1", "::1", "co.uk", "localhost", "a..com", "-x.com", "x-.com", "x.com\x00", string([]byte{0xff}), "a_b.com", "x.com.."} {
		if _, err := ParseDomainList([]byte(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if _, err := ParseDomainList([]byte(strings.Repeat(" ", MaxFileBytes+1))); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if _, err := ParseDomainList([]byte("x.com\nhttps://bad.com")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatal(err)
	}
}

func TestPolicyDigestAndLimit(t *testing.T) {
	a, _ := NewPolicy(true, []string{"x.com", "X.com", "youtube.com"})
	b, _ := NewPolicy(true, []string{"youtube.com", "x.com"})
	c, _ := NewPolicy(false, b.Domains())
	if a.Digest() != b.Digest() || a.Digest() == c.Digest() || c.Matches("x.com") {
		t.Fatal("unstable policy identity")
	}
	if _, err := NewPolicy(false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPolicy(true, nil); err == nil {
		t.Fatal("empty enabled policy")
	}
	if _, err := NewPolicy(true, make([]string, MaxDomains+1)); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
}

func FuzzDomainList(f *testing.F) {
	f.Add([]byte("x.com\nyoutube.com"))
	f.Add([]byte("\ufeffпример.рф\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		domains, err := ParseDomainList(data)
		if err != nil {
			return
		}
		p, err := NewPolicy(true, domains)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range domains {
			if !p.Matches(d) {
				t.Fatal(d)
			}
		}
	})
}
