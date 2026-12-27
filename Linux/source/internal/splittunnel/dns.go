// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const MaxDNSPacket = 65535

// DNSExchange must pin selected traffic to a usable tunnel and never fall back to WAN.
type DNSExchange func(context.Context, []byte, bool) ([]byte, error)

type DNSHandler struct {
	session  *Session
	exchange DNSExchange
}

func NewDNSHandler(session *Session, exchange DNSExchange) (*DNSHandler, error) {
	if session == nil || exchange == nil {
		return nil, ErrInvalid
	}
	return &DNSHandler{session: session, exchange: exchange}, nil
}

// Handle only succeeds for selected answers after durable guards and routes commit.
func (h *DNSHandler) Handle(ctx context.Context, packet []byte) ([]byte, error) {
	if len(packet) == 0 || len(packet) > MaxDNSPacket {
		return nil, ErrInvalid
	}
	var query dnsmessage.Message
	if err := query.Unpack(packet); err != nil {
		return nil, ErrInvalid
	}
	if query.Response || query.OpCode != 0 || len(query.Questions) != 1 || len(query.Answers) != 0 || len(query.Authorities) != 0 {
		return nil, ErrInvalid
	}
	q := query.Questions[0]
	if q.Class != dnsmessage.ClassINET {
		return dnsFailure(query, dnsmessage.RCodeNotImplemented)
	}
	// Firefox's automatic DoH must use system DNS while split routes depend on its answers.
	if strings.EqualFold(q.Name.String(), "use-application-dns.net.") {
		return dnsFailure(query, dnsmessage.RCodeNameError)
	}
	selected := h.session.Policy().Matches(q.Name.String())
	var token uint64
	if selected {
		var err error
		token, err = h.session.Token()
		if err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		if q.Type == 64 || q.Type == 65 || q.Type == dnsmessage.TypeALL {
			return dnsFailure(query, dnsmessage.RCodeNotImplemented)
		}
	}
	reply, err := h.lookup(ctx, packet, query, selected)
	if err != nil {
		return dnsFailure(query, dnsmessage.RCodeServerFailure)
	}
	addresses, aliasSelected, err := answerAddresses(reply, h.session.Policy())
	if err != nil {
		return dnsFailure(query, dnsmessage.RCodeServerFailure)
	}
	if aliasSelected && !selected {
		token, err = h.session.Token()
		if err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		if q.Type == 64 || q.Type == 65 || q.Type == dnsmessage.TypeALL {
			return dnsFailure(query, dnsmessage.RCodeNotImplemented)
		}
		reply, err = h.lookup(ctx, packet, query, true)
		if err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		addresses, _, err = answerAddresses(reply, h.session.Policy())
		if err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
		selected = true
	}
	if selected {
		if err := h.session.Commit(ctx, token, addresses); err != nil {
			return dnsFailure(query, dnsmessage.RCodeServerFailure)
		}
	}
	// Do not let unrelated additional records seed an application cache outside classification.
	additional := reply.Additionals[:0]
	for _, r := range reply.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT {
			additional = append(additional, r)
		}
	}
	if len(additional) != len(reply.Additionals) {
		reply.AuthenticData = false
	}
	reply.Additionals = additional
	return reply.Pack()
}

func (h *DNSHandler) lookup(ctx context.Context, packet []byte, query dnsmessage.Message, selected bool) (dnsmessage.Message, error) {
	data, err := h.exchange(ctx, packet, selected)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	if len(data) == 0 || len(data) > MaxDNSPacket {
		return dnsmessage.Message{}, ErrInvalid
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(data); err != nil {
		return reply, ErrInvalid
	}
	if !reply.Response || reply.Truncated || reply.OpCode != query.OpCode || reply.ID != query.ID || len(reply.Questions) != 1 {
		return reply, ErrInvalid
	}
	q, r := query.Questions[0], reply.Questions[0]
	if !strings.EqualFold(q.Name.String(), r.Name.String()) || q.Type != r.Type || q.Class != r.Class {
		return reply, ErrInvalid
	}
	return reply, nil
}

func answerAddresses(reply dnsmessage.Message, policy Policy) ([]netip.Addr, bool, error) {
	if reply.RCode != dnsmessage.RCodeSuccess {
		if len(reply.Answers) != 0 {
			return nil, false, ErrInvalid
		}
		return nil, false, nil
	}
	current := strings.ToLower(reply.Questions[0].Name.String())
	seen := make(map[string]bool)
	selected := false
	addresses := []netip.Addr{}
	for depth := 0; depth < 16; depth++ {
		if seen[current] {
			return nil, false, ErrInvalid
		}
		seen[current] = true
		selected = selected || policy.Matches(current)
		alias := ""
		count := 0
		for _, record := range reply.Answers {
			if !strings.EqualFold(record.Header.Name.String(), current) {
				continue
			}
			if record.Header.Class != dnsmessage.ClassINET {
				return nil, false, ErrInvalid
			}
			switch r := record.Body.(type) {
			case *dnsmessage.CNAMEResource:
				next := strings.ToLower(r.CNAME.String())
				if alias != "" && alias != next {
					return nil, false, ErrInvalid
				}
				alias = next
			case *dnsmessage.AResource:
				addresses = append(addresses, netip.AddrFrom4(r.A))
				count++
			case *dnsmessage.AAAAResource:
				addresses = append(addresses, netip.AddrFrom16(r.AAAA))
				count++
			}
		}
		if alias == "" {
			for _, record := range reply.Answers {
				if !seen[strings.ToLower(record.Header.Name.String())] {
					return nil, false, ErrInvalid
				}
			}
			return addresses, selected, nil
		}
		if count != 0 {
			return nil, false, ErrInvalid
		}
		current = alias
	}
	return nil, false, errors.New("DNS alias chain too long")
}

func dnsFailure(query dnsmessage.Message, code dnsmessage.RCode) ([]byte, error) {
	return (&dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true, RCode: code}, Questions: query.Questions}).Pack()
}
