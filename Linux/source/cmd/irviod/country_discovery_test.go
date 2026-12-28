// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package main

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Irviodotnet/Irvio/internal/rendezvous"
)

func TestCountryDiscoverySharesOneSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		p := &idleOwnerProbe{query: func(ctx context.Context) (rendezvous.AvailableCountries, error) {
			select {
			case <-release:
				return rendezvous.AvailableCountries{Status: rendezvous.AvailableCountriesReady, Codes: []string{"FI"}, GeneratedAt: time.Now()}, nil
			case <-ctx.Done():
				return rendezvous.AvailableCountries{}, ctx.Err()
			}
		}}
		d := &desktopController{daemon: p}
		results := make(chan []string, 8)
		for i := 0; i < cap(results); i++ {
			go func() {
				got, err := d.AvailableCountries(context.Background(), true)
				if err != nil {
					t.Errorf("overlapping refresh: %v", err)
				}
				results <- got.Codes
			}()
		}
		synctest.Wait()
		close(release)
		for i := 0; i < cap(results); i++ {
			codes := <-results
			if len(codes) != 1 || codes[0] != "FI" {
				t.Errorf("incorrect or aliased snapshot: %v", codes)
				continue
			}
			codes[0] = "DE"
		}
		if p.queries != 1 {
			t.Fatalf("got %d network queries, want one", p.queries)
		}
	})
}

func TestCountryDiscoveryIndependentCancellation(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			failure := errors.New("probe failed")
			release := make(chan struct{})
			p := &idleOwnerProbe{query: func(ctx context.Context) (rendezvous.AvailableCountries, error) {
				select {
				case <-release:
					return rendezvous.AvailableCountries{}, failure
				case <-ctx.Done():
					return rendezvous.AvailableCountries{}, ctx.Err()
				}
			}}
			d := &desktopController{daemon: p}
			request := func(ctx context.Context) <-chan error {
				done := make(chan error, 1)
				go func() {
					_, err := d.AvailableCountries(ctx, true)
					done <- err
				}()
				synctest.Wait()
				return done
			}
			var canceled, survivor <-chan error
			if cancelFirst {
				canceled, survivor = request(ctx), request(context.Background())
			} else {
				survivor, canceled = request(context.Background()), request(ctx)
			}
			cancel()
			synctest.Wait()
			select {
			case err := <-canceled:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("canceled caller: %v", err)
				}
			default:
				t.Error("canceled caller blocked")
			}
			close(release)
			if err := <-survivor; !errors.Is(err, failure) || p.queries != 1 {
				t.Fatalf("survivor: %v, probes: %d", err, p.queries)
			}
		})
	}
}

func TestCountryDiscoveryStopsOnLastReaderOrCommand(t *testing.T) {
	for _, command := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stopped := false
			p := &idleOwnerProbe{query: func(ctx context.Context) (rendezvous.AvailableCountries, error) {
				<-ctx.Done()
				stopped = true
				return rendezvous.AvailableCountries{}, ctx.Err()
			}}
			d := &desktopController{daemon: p}
			done := make(chan error, 2)
			for i := 0; i < cap(done); i++ {
				go func() {
					_, err := d.AvailableCountries(ctx, true)
					done <- err
				}()
			}
			synctest.Wait()
			if command {
				d.lockCommand()
				d.mu.Unlock()
			} else {
				cancel()
			}
			for i := 0; i < cap(done); i++ {
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected result: %v", err)
				}
			}
			if !stopped || p.queries != 1 {
				t.Fatal("shared discovery outlived its readers or overlapped a command")
			}
		})
	}
}
