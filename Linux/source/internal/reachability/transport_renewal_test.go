// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package reachability

import (
	"context"
	"errors"
	"fmt"
	"github.com/libp2p/go-libp2p/core/network"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestRenewalResetClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		keep bool
	}{
		{"reset", network.ErrReset, true},
		{"wrapped reset", fmt.Errorf("read: %w", network.ErrReset), true},
		{"reset quorum", errors.Join(network.ErrReset, ErrInsufficient), true},
		{"TCP reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, true},
		{"identity", errors.Join(network.ErrReset, ErrIdentityMismatch), false},
		{"protocol", errors.Join(network.ErrReset, ErrInvalidMessage), false},
		{"cancel", context.Canceled, false},
		{"unknown", errors.New("transport failed"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, request := controllerFixture(t)
			if err := c.Enable(context.Background(), request); err != nil {
				t.Fatal(err)
			}
			before := c.Snapshot()
			published := 0
			c.config.Publish = func(context.Context, *Proof) error { published++; return nil }
			_ = c.complete(before.Generation, request, verificationResult{err: tc.err})
			after := c.Snapshot()
			if after.Ready(time.Now()) != tc.keep {
				t.Fatalf("ready=%v error=%v", after.Ready(time.Now()), tc.err)
			}
			if tc.keep && (!after.Proof.ExpiresAt.Equal(before.Proof.ExpiresAt) || published != 0) {
				t.Fatal("proof extended or republished")
			}
			if tc.keep {
				c.mu.Lock()
				c.snapshot.Proof.ExpiresAt = time.Now().Add(-time.Second)
				c.mu.Unlock()
				_ = c.complete(before.Generation, request, verificationResult{err: tc.err})
				if c.Snapshot().Ready(time.Now()) {
					t.Fatal("expired proof retained")
				}
			}
		})
	}
}
