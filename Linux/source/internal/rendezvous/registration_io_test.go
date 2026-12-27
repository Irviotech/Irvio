// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"context"
	"errors"
	irviov1 "github.com/Irviodotnet/Irvio/proto/irvio/v1"
	"github.com/libp2p/go-libp2p/core/network"
	libprotocol "github.com/libp2p/go-libp2p/core/protocol"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"
)

type blockedRegistrationStream struct {
	network.Stream
	entered        chan struct{}
	released       chan struct{}
	enter, release sync.Once
}

func (s *blockedRegistrationStream) Write([]byte) (int, error) {
	s.enter.Do(func() { close(s.entered) })
	<-s.released
	return 0, io.ErrClosedPipe
}
func (s *blockedRegistrationStream) SetWriteDeadline(time.Time) error { return nil }
func (s *blockedRegistrationStream) Reset() error {
	s.release.Do(func() { close(s.released) })
	return nil
}
func (s *blockedRegistrationStream) Close() error { return s.Reset() }
func blockedStream() *blockedRegistrationStream {
	return &blockedRegistrationStream{entered: make(chan struct{}), released: make(chan struct{})}
}

func TestRegistrationCloseBoundedWrite(t *testing.T) {
	s := blockedStream()
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &RegistrationClient{stream: s, context: life, cancel: cancel, config: DefaultConfig()}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer stop()
	start := time.Now()
	_ = r.Close(ctx)
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("close ignored deadline")
	}
	select {
	case <-r.closeDone:
	case <-time.After(time.Second):
		t.Fatal("close worker leaked")
	}
	for i := 0; i < 10; i++ {
		_ = r.Close(context.Background())
	}
}

func TestRegistrationWriterQueueCancellationAndTerminal(t *testing.T) {
	s := blockedStream()
	var w registrationWriter
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	frame := &irviov1.RendezvousFrame{Message: &irviov1.RendezvousFrame_Unregister{Unregister: &irviov1.RendezvousUnregister{ProtocolVersion: 1}}}
	go func() { first <- w.write(ctx, s, frame, MaxFrameSize, time.Second) }()
	<-s.entered
	short, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if err := w.write(short, s, frame, MaxFrameSize, time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-first:
	case <-time.After(time.Second):
		t.Fatal("blocked writer leaked")
	}
	if err := w.write(context.Background(), s, frame, MaxFrameSize, time.Second); !errors.Is(err, ErrClosed) {
		t.Fatalf("terminal stream reused: %v", err)
	}
}

func TestRegistrationWriterRealStreamBackpressure(t *testing.T) {
	server, _ := newRendezvousHost(t)
	client, _ := newRendezvousHost(t)
	release := make(chan struct{})
	defer close(release)
	protocol := libprotocol.ID("/irvio/test/blocked-registration/1")
	server.SetStreamHandler(protocol, func(s network.Stream) { <-release; _ = s.Reset() })
	connectRendezvousHosts(t, client, server)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stream, err := client.NewStream(ctx, server.ID(), protocol)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Reset()
	var w registrationWriter
	frame := &irviov1.RendezvousFrame{Message: &irviov1.RendezvousFrame_Signal{Signal: &irviov1.RendezvousSignal{SignedMessage: make([]byte, 32000)}}}
	for i := 0; i < 1000; i++ {
		if err = w.write(ctx, stream, frame, MaxFrameSize, 100*time.Millisecond); err != nil {
			if errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("did not exercise transport backpressure")
}

func TestRegistrationCloseRepeatedNoWorkerGrowth(t *testing.T) {
	baseline := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		s := blockedStream()
		life, cancel := context.WithCancel(context.Background())
		r := &RegistrationClient{stream: s, context: life, cancel: cancel, config: DefaultConfig()}
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Millisecond)
		_ = r.Close(ctx)
		stop()
		select {
		case <-r.closeDone:
		case <-time.After(time.Second):
			t.Fatal("worker remained alive")
		}
	}
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > baseline+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if runtime.NumGoroutine() > baseline+2 {
		t.Fatalf("goroutines baseline=%d final=%d", baseline, runtime.NumGoroutine())
	}
}
