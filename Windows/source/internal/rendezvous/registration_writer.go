// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"context"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"google.golang.org/protobuf/proto"
)

// registrationWriter bounds queueing and I/O without changing the read deadline.
type registrationWriter struct {
	once     sync.Once
	gate     chan struct{}
	terminal bool
}

func (w *registrationWriter) write(ctx context.Context, stream network.Stream, frame proto.Message, limit int, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = DefaultConfig().PendingTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	w.once.Do(func() { w.gate = make(chan struct{}, 1) })
	select {
	case w.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-w.gate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.terminal {
		return ErrClosed
	}
	deadline, _ := ctx.Deadline()
	if err := stream.SetWriteDeadline(deadline); err != nil {
		w.terminal = true
		_ = stream.Reset()
		return err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = stream.Reset(); close(done) })
	err := writeProtoFrameLimit(stream, frame, limit)
	if !stop() {
		<-done
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		w.terminal = true
		_ = stream.Reset()
		return err
	}
	if err = stream.SetWriteDeadline(time.Time{}); err != nil {
		w.terminal = true
		_ = stream.Reset()
	}
	return err
}
