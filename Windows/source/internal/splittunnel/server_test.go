// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestLoopbackDNSTCPUDPAndCleanup(t *testing.T) {
	session, _, _ := newFixture(t)
	handler, _ := NewDNSHandler(session, func(_ context.Context, packet []byte, _ bool) ([]byte, error) { return dnsAnswer(packet, nil) })
	server, err := ListenDNS(context.Background(), netip.MustParseAddrPort("127.0.0.1:0"), handler, 4, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for _, network := range []string{"udp", "tcp"} {
		connection, err := net.DialTimeout(network, server.Address().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		query := dnsQuery(t, "x.com.", dnsmessage.TypeA)
		var data []byte
		if network == "tcp" {
			if err := writeTCPMessage(connection, query); err != nil {
				t.Fatal(err)
			}
			var length [2]byte
			if _, err := io.ReadFull(connection, length[:]); err != nil {
				t.Fatal(err)
			}
			data = make([]byte, int(binary.BigEndian.Uint16(length[:])))
			if _, err := io.ReadFull(connection, data); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := connection.Write(query); err != nil {
				t.Fatal(err)
			}
			data = make([]byte, 4096)
			n, err := connection.Read(data)
			if err != nil {
				t.Fatal(err)
			}
			data = data[:n]
		}
		connection.Close()
		responseCode(t, data, nil, dnsmessage.RCodeSuccess)
	}
	address := server.Address()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := ListenDNS(context.Background(), address, handler, 1, time.Second)
	if err != nil {
		t.Fatal("listener residue", err)
	}
	other.Close()
}

func TestDNSListenerRejectsPublicBindAndStopsIdleTCP(t *testing.T) {
	session, _, _ := newFixture(t)
	handler, _ := NewDNSHandler(session, func(_ context.Context, packet []byte, _ bool) ([]byte, error) { return dnsAnswer(packet, nil) })
	if server, err := ListenDNS(context.Background(), netip.MustParseAddrPort("0.0.0.0:0"), handler, 2, time.Second); err == nil {
		server.Close()
		t.Fatal("public resolver")
	}
	server, err := ListenDNS(context.Background(), netip.MustParseAddrPort("127.0.0.1:0"), handler, 2, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := net.Dial("tcp", server.Address().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	done := make(chan struct{})
	go func() { server.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle TCP blocks shutdown")
	}
}

func TestDNSExchangeTCPFallbackNeverChangesPath(t *testing.T) {
	paths := []bool{}
	networks := []string{}
	dial := func(_ context.Context, network string, _ netip.AddrPort, selected bool) (net.Conn, error) {
		paths = append(paths, selected)
		networks = append(networks, network)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var query []byte
			if network == "tcp" {
				var size [2]byte
				if _, err := io.ReadFull(server, size[:]); err != nil {
					return
				}
				query = make([]byte, int(binary.BigEndian.Uint16(size[:])))
				if _, err := io.ReadFull(server, query); err != nil {
					return
				}
			} else {
				query = make([]byte, 4096)
				n, err := server.Read(query)
				if err != nil {
					return
				}
				query = query[:n]
			}
			response, err := dnsAnswer(query, func(q *dnsmessage.Message) { q.Truncated = network == "udp" })
			if err != nil {
				return
			}
			if network == "tcp" {
				_ = writeTCPMessage(server, response)
			} else {
				_, _ = server.Write(response)
			}
		}()
		return client, nil
	}
	exchange, err := NewDNSExchange(dial, netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("8.8.8.8:53"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	data, err := exchange(context.Background(), dnsQuery(t, "x.com.", dnsmessage.TypeA), true)
	responseCode(t, data, err, dnsmessage.RCodeSuccess)
	if len(paths) != 2 || !paths[0] || !paths[1] || networks[0] != "udp" || networks[1] != "tcp" {
		t.Fatal(paths, networks)
	}
}
