// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsQuery(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	data, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func dnsAnswer(packet []byte, modify func(*dnsmessage.Message)) ([]byte, error) {
	var q dnsmessage.Message
	if err := q.Unpack(packet); err != nil {
		return nil, err
	}
	q.Response = true
	q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}}}}
	if modify != nil {
		modify(&q)
	}
	return q.Pack()
}
func responseCode(t *testing.T, data []byte, err error, code dnsmessage.RCode) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var response dnsmessage.Message
	if err := response.Unpack(data); err != nil {
		t.Fatal(err)
	}
	if response.RCode != code {
		t.Fatalf("code %v want %v", response.RCode, code)
	}
}

func TestDNSSelectedCommitAndDirectWithoutTunnel(t *testing.T) {
	s, b, _ := newFixture(t)
	paths := []bool{}
	h, _ := NewDNSHandler(s, func(_ context.Context, packet []byte, selected bool) ([]byte, error) {
		paths = append(paths, selected)
		return dnsAnswer(packet, nil)
	})
	data, err := h.Handle(context.Background(), dnsQuery(t, "video.x.com.", dnsmessage.TypeA))
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	if !reflect.DeepEqual(paths, []bool{true}) || !reflect.DeepEqual(b.steps, []string{"persist", "protect", "route"}) {
		t.Fatal(paths, b.steps)
	}
	s.Suspend()
	b.steps = nil
	data, err = h.Handle(context.Background(), dnsQuery(t, "example.org.", dnsmessage.TypeA))
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	if !reflect.DeepEqual(paths, []bool{true, false}) || len(b.steps) != 0 {
		t.Fatal(paths, b.steps)
	}
	data, err = h.Handle(context.Background(), dnsQuery(t, "x.com.", dnsmessage.TypeA))
	responseCode(t, data, err, dnsmessage.RCodeServerFailure)
	if len(paths) != 2 {
		t.Fatal("selected query escaped without tunnel")
	}
}

func TestDNSFailuresNeverReturnSelectedAddress(t *testing.T) {
	for _, failure := range []string{"exchange", "persist", "protect", "route", "migration", "wrong-id", "wrong-question", "rebind", "unrelated", "truncated"} {
		t.Run(failure, func(t *testing.T) {
			s, b, _ := newFixture(t)
			b.fail = failure
			h, _ := NewDNSHandler(s, func(_ context.Context, packet []byte, selected bool) ([]byte, error) {
				if !selected {
					t.Fatal("WAN fallback")
				}
				if failure == "exchange" {
					return nil, errors.New("offline")
				}
				if failure == "migration" {
					s.Suspend()
					if err := s.Resume(context.Background()); err != nil {
						t.Fatal(err)
					}
				}
				return dnsAnswer(packet, func(q *dnsmessage.Message) {
					switch failure {
					case "wrong-id":
						q.ID++
					case "wrong-question":
						q.Questions[0].Type = dnsmessage.TypeAAAA
					case "rebind":
						q.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}
					case "unrelated":
						q.Answers[0].Header.Name = dnsmessage.MustNewName("evil.org.")
					case "truncated":
						q.Truncated = true
					}
				})
			})
			data, err := h.Handle(context.Background(), dnsQuery(t, "x.com.", dnsmessage.TypeA))
			responseCode(t, data, err, dnsmessage.RCodeServerFailure)
		})
	}
}

func TestDNSAliasRequeriesTunnel(t *testing.T) {
	s, _, _ := newFixture(t)
	paths := []bool{}
	h, _ := NewDNSHandler(s, func(_ context.Context, packet []byte, selected bool) ([]byte, error) {
		paths = append(paths, selected)
		return dnsAnswer(packet, func(q *dnsmessage.Message) {
			alias := dnsmessage.MustNewName("x.com.")
			q.Answers[0].Header.Name = alias
			q.Answers = append(q.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 10}, Body: &dnsmessage.CNAMEResource{CNAME: alias}})
		})
	})
	data, err := h.Handle(context.Background(), dnsQuery(t, "example.org.", dnsmessage.TypeA))
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	if !reflect.DeepEqual(paths, []bool{false, true}) {
		t.Fatal(paths)
	}
}

func TestDNSAutomaticDoHCanaryOnlyInSplitResolver(t *testing.T) {
	s, b, _ := newFixture(t)
	calls := 0
	h, _ := NewDNSHandler(s, func(_ context.Context, packet []byte, selected bool) ([]byte, error) {
		calls++
		return dnsAnswer(packet, nil)
	})
	for _, suspended := range []bool{false, true} {
		if suspended {
			s.Suspend()
		}
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, 65} {
			wire, err := h.Handle(context.Background(), dnsQuery(t, "Use-Application-DNS.Net.", typ))
			responseCode(t, wire, err, dnsmessage.RCodeNameError)
			var msg dnsmessage.Message
			if err := msg.Unpack(wire); err != nil || len(msg.Answers) != 0 || !msg.Response || msg.ID != 77 {
				t.Fatal("invalid local negative answer", err)
			}
		}
	}
	if calls != 0 || len(b.steps) != 0 {
		t.Fatal("canary touched upstream or routes", calls, b.steps)
	}
	wire, err := h.Handle(context.Background(), dnsQuery(t, "sub.use-application-dns.net.", dnsmessage.TypeA))
	responseCode(t, wire, err, dnsmessage.RCodeSuccess)
	if calls != 1 {
		t.Fatal("unrelated name intercepted")
	}
}

func TestDNSRejectUnsupportedAddressHints(t *testing.T) {
	s, _, _ := newFixture(t)
	h, _ := NewDNSHandler(s, func(context.Context, []byte, bool) ([]byte, error) { t.Fatal("unexpected exchange"); return nil, nil })
	for _, typ := range []dnsmessage.Type{64, 65, dnsmessage.TypeALL} {
		data, err := h.Handle(context.Background(), dnsQuery(t, "x.com.", typ))
		responseCode(t, data, err, dnsmessage.RCodeNotImplemented)
	}
}
