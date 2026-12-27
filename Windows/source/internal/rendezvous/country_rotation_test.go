// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package rendezvous

import (
	"context"
	"errors"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"slices"
	"testing"
	"time"
)

func TestCountryRotationCoverageAndBound(t *testing.T) {
	for _, count := range []int{11, 32} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			peers := make([]peer.ID, count)
			for i := range peers {
				peers[i] = peer.ID(fmt.Sprintf("server-%02d", i))
			}
			fixture := &countryListerFixture{values: map[peer.ID][]string{peers[count-1]: {"NL"}}}
			a, err := NewCountryAggregator(CountryAggregatorOptions{Local: "client", Client: fixture, Provider: StaticServerProvider{Peers: peers}})
			if err != nil {
				t.Fatal(err)
			}
			var result AvailableCountries
			for i := 0; i < (count+9)/10; i++ {
				before := fixture.calls
				result, err = a.Get(context.Background(), true)
				if err != nil {
					t.Fatal(err)
				}
				if fixture.calls-before > 10 {
					t.Fatal("RPC limit exceeded")
				}
			}
			if !slices.Contains(result.Codes, "NL") || len(a.observations) != count {
				t.Fatalf("coverage: %+v snapshots=%d", result, len(a.observations))
			}
			for i := 0; i < 6; i++ {
				result, _ = a.Get(context.Background(), true)
				if !slices.Contains(result.Codes, "NL") {
					t.Fatal("rotation erased fresh country")
				}
			}
		})
	}
}

func TestCountryObservationExpiryEmptyAndPartial(t *testing.T) {
	now := time.Now()
	fixture := &countryListerFixture{values: map[peer.ID][]string{"s1": {"NL"}}, errors: make(map[peer.ID]error)}
	a, err := NewCountryAggregator(CountryAggregatorOptions{Local: "client", Client: fixture, Provider: StaticServerProvider{Peers: []peer.ID{"s1"}}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := a.Get(context.Background(), true)
	if first.Status != AvailableCountriesReady {
		t.Fatal(first)
	}
	fixture.errors["s1"] = errors.New("transport unavailable")
	now = now.Add(50 * time.Second)
	partial, _ := a.Get(context.Background(), true)
	if partial.Status != AvailableCountriesPartial || !slices.Contains(partial.Codes, "NL") {
		t.Fatal(partial)
	}
	now = now.Add(11 * time.Second)
	expired, _ := a.Get(context.Background(), false)
	if len(expired.Codes) != 0 || expired.Status != AvailableCountriesUnavailable {
		t.Fatalf("stale snapshot survived: %+v", expired)
	}
	delete(fixture.errors, "s1")
	_, _ = a.Get(context.Background(), true)
	fixture.values["s1"] = nil
	empty, _ := a.Get(context.Background(), true)
	if empty.Status != AvailableCountriesEmpty || len(empty.Codes) != 0 {
		t.Fatalf("successful empty did not replace: %+v", empty)
	}
}
