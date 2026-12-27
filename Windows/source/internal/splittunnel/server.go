// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Server owns loopback listeners only; callers must restore OS DNS before Close.
type Server struct {
	udp    *net.UDPConn
	tcp    *net.TCPListener
	cancel context.CancelFunc
	wg     sync.WaitGroup
	close  sync.Once
}

func ListenDNS(parent context.Context, address netip.AddrPort, handler *DNSHandler, concurrency int, timeout time.Duration) (*Server, error) {
	if parent == nil || handler == nil || !address.IsValid() || !address.Addr().IsLoopback() || address.Addr().Zone() != "" || concurrency < 1 || concurrency > 256 || timeout <= 0 || timeout > 30*time.Second {
		return nil, ErrInvalid
	}
	tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(address))
	if err != nil {
		return nil, err
	}
	bound := tcp.Addr().(*net.TCPAddr).AddrPort()
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(bound))
	if err != nil {
		tcp.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	s := &Server{udp: udp, tcp: tcp, cancel: cancel}
	slots := make(chan struct{}, concurrency)
	s.wg.Add(2)
	go s.serveUDP(ctx, handler, slots, timeout)
	go s.serveTCP(ctx, handler, slots, timeout)
	context.AfterFunc(ctx, func() { udp.Close(); tcp.Close() })
	return s, nil
}

func (s *Server) Address() netip.AddrPort { return s.tcp.Addr().(*net.TCPAddr).AddrPort() }

func (s *Server) Close() error {
	s.close.Do(func() { s.cancel(); s.udp.Close(); s.tcp.Close() })
	s.wg.Wait()
	return nil
}

func (s *Server) serveUDP(ctx context.Context, handler *DNSHandler, slots chan struct{}, timeout time.Duration) {
	defer s.wg.Done()
	buffer := make([]byte, MaxDNSPacket)
	for {
		n, address, err := s.udp.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		if !address.Addr().IsLoopback() {
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			continue
		}
		packet := append([]byte(nil), buffer[:n]...)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-slots }()
			queryCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			response, err := handler.Handle(queryCtx, packet)
			if err != nil || queryCtx.Err() != nil {
				return
			}
			response = truncateUDP(packet, response)
			if len(response) != 0 {
				_, _ = s.udp.WriteToUDPAddrPort(response, address)
			}
		}()
	}
}

func truncateUDP(query, response []byte) []byte {
	var q, r dnsmessage.Message
	if q.Unpack(query) != nil || r.Unpack(response) != nil {
		return nil
	}
	limit := 512
	for _, a := range q.Additionals {
		if a.Header.Type == dnsmessage.TypeOPT && int(a.Header.Class) > limit {
			limit = min(1232, int(a.Header.Class))
		}
	}
	if len(response) <= limit {
		return response
	}
	r.Truncated = true
	r.AuthenticData = false
	r.Answers, r.Authorities, r.Additionals = nil, nil, nil
	data, _ := r.Pack()
	return data
}

func (s *Server) serveTCP(ctx context.Context, handler *DNSHandler, slots chan struct{}, timeout time.Duration) {
	defer s.wg.Done()
	for {
		connection, err := s.tcp.AcceptTCP()
		if err != nil {
			return
		}
		if !connection.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().IsLoopback() {
			connection.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			connection.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-slots }()
			defer connection.Close()
			stop := context.AfterFunc(ctx, func() { connection.Close() })
			defer stop()
			for count := 0; count < 32; count++ {
				if connection.SetDeadline(time.Now().Add(timeout)) != nil {
					return
				}
				var length [2]byte
				if _, err := io.ReadFull(connection, length[:]); err != nil {
					return
				}
				packet := make([]byte, int(binary.BigEndian.Uint16(length[:])))
				if len(packet) == 0 {
					return
				}
				if _, err := io.ReadFull(connection, packet); err != nil {
					return
				}
				queryCtx, cancel := context.WithTimeout(ctx, timeout)
				response, err := handler.Handle(queryCtx, packet)
				cancel()
				if err != nil {
					return
				}
				if err := writeTCPMessage(connection, response); err != nil {
					return
				}
			}
		}()
	}
}

func writeTCPMessage(w io.Writer, packet []byte) error {
	if len(packet) == 0 || len(packet) > MaxDNSPacket {
		return ErrInvalid
	}
	message := make([]byte, len(packet)+2)
	binary.BigEndian.PutUint16(message, uint16(len(packet)))
	copy(message[2:], packet)
	for len(message) > 0 {
		n, err := w.Write(message)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		message = message[n:]
	}
	return nil
}

// PinnedDial is supplied by the platform runtime; selected=true forbids WAN fallback.
type PinnedDial func(context.Context, string, netip.AddrPort, bool) (net.Conn, error)

func NewDNSExchange(dial PinnedDial, direct, tunnel netip.AddrPort, timeout time.Duration) (DNSExchange, error) {
	if dial == nil || !direct.IsValid() || !tunnel.IsValid() || direct.Port() == 0 || tunnel.Port() == 0 ||
		direct.Addr().IsLoopback() || tunnel.Addr().IsLoopback() ||
		direct.Addr().IsUnspecified() || tunnel.Addr().IsUnspecified() ||
		direct.Addr().IsMulticast() || tunnel.Addr().IsMulticast() || timeout <= 0 || timeout > 30*time.Second {
		return nil, ErrInvalid
	}
	return func(ctx context.Context, packet []byte, selected bool) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		server := direct
		if selected {
			server = tunnel
		}
		response, err := exchange(ctx, dial, "udp", server, selected, packet)
		if err != nil {
			return nil, err
		}
		var message dnsmessage.Message
		if err := message.Unpack(response); err != nil {
			return nil, err
		}
		if message.Truncated {
			return exchange(ctx, dial, "tcp", server, selected, packet)
		}
		return response, nil
	}, nil
}

func exchange(ctx context.Context, dial PinnedDial, network string, server netip.AddrPort, selected bool, packet []byte) ([]byte, error) {
	connection, err := dial(ctx, network, server, selected)
	if err != nil {
		return nil, err
	}
	if connection == nil {
		return nil, ErrInvalid
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { connection.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, ErrInvalid
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if network == "tcp" {
		if err := writeTCPMessage(connection, packet); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(connection, size[:]); err != nil {
			return nil, err
		}
		response := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if len(response) == 0 {
			return nil, ErrInvalid
		}
		_, err := io.ReadFull(connection, response)
		return response, err
	}
	if n, err := connection.Write(packet); err != nil || n != len(packet) {
		return nil, errors.Join(err, io.ErrShortWrite)
	}
	response := make([]byte, MaxDNSPacket)
	n, err := connection.Read(response)
	return response[:n], err
}
