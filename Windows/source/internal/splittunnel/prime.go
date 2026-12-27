// IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
package splittunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// PrimeListed covers common cached answers; other names are learned on demand by Handle.
func (e *Engine) PrimeListed(ctx context.Context, ipv4, ipv6 bool) error {
	token, err := e.session.Token()
	if err != nil {
		return err
	}
	probe, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	names := e.session.Policy().Domains()
	jobs := make(chan dnsmessage.Question, 64)
	for _, name := range names[:min(32, len(names))] {
		qname, err := dnsmessage.NewName(name + ".")
		if err != nil || name == "use-application-dns.net" {
			continue
		}
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			if typ == dnsmessage.TypeA && ipv4 || typ == dnsmessage.TypeAAAA && ipv6 {
				jobs <- dnsmessage.Question{Name: qname, Type: typ, Class: dnsmessage.ClassINET}
			}
		}
	}
	close(jobs)
	var wg sync.WaitGroup
	var mu sync.Mutex
	addresses := make(map[netip.Addr]struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for q := range jobs {
				if probe.Err() != nil {
					return
				}
				var id [2]byte
				rand.Read(id[:])
				query := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
				wire, err := query.Pack()
				if err != nil {
					continue
				}
				reply, err := e.handler.lookup(probe, wire, query, true)
				if err != nil {
					continue
				}
				ips, _, err := answerAddresses(reply, e.session.Policy())
				if err != nil || slices.ContainsFunc(ips, func(a netip.Addr) bool { return !PublicDestination(a) || a.Is4() != (q.Type == dnsmessage.TypeA) }) {
					continue
				}
				mu.Lock()
				for _, a := range ips {
					if len(addresses) >= 128 {
						break
					}
					addresses[a] = struct{}{}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(addresses) == 0 {
		return nil
	}
	// A slow or unresolvable name must not cancel the durable batch for successful answers.
	err = e.session.Commit(ctx, token, sortedAddresses(addresses))
	if errors.Is(err, ErrCapacity) {
		return nil
	}
	return err
}
