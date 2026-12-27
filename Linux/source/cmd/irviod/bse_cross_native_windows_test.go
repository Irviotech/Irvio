// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Irviodotnet/Irvio/internal/localapi"
	"github.com/Irviodotnet/Irvio/internal/productbootstrap"
	localv1 "github.com/Irviodotnet/Irvio/proto/irvio/local/v1"
	"github.com/amnezia-vpn/amneziawg-go/v3/bseclock"
)

func TestWindowsBSECrossPlatformConnection(t *testing.T) {
	if os.Getenv("IRVIO_BSE_PRODUCT_GLOBAL_DOWNSTREAM") == "1" {
		verifyBSEGlobalDownstream(t)
		return
	}
	path := os.Getenv("IRVIO_BSE_CROSS_READY")
	if path == "" {
		t.Skip("explicit cross-platform disposable lab required")
	}
	var fixture struct {
		Bootstrap string `json:"bootstrap"`
		HTTP      string `json:"probe_http"`
		Egress    string `json:"expected_egress"`
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.HTTP != "http://198.51.100.2:18080/" || fixture.Egress != "192.168.23.2" {
		t.Fatal("unexpected isolated probe topology")
	}
	cycles := 1
	if value := os.Getenv("IRVIO_BSE_CONNECT_CYCLES"); value != "" {
		cycles, err = strconv.Atoi(value)
		if err != nil || cycles < 1 || cycles > 100 {
			t.Fatal("IRVIO_BSE_CONNECT_CYCLES must be between 1 and 100")
		}
	}
	limit := time.Duration(cycles) * 100 * time.Second
	if os.Getenv("IRVIO_BSE_PRODUCT_GLOBAL_HOST") != "" {
		if cycles != 1 || os.Getenv("IRVIO_BSE_PRIVATE_INVITATION") != "" {
			t.Fatal("global dual-role host requires one global cycle")
		}
		limit = 5 * time.Minute
	}
	if os.Getenv("IRVIO_BSE_PRODUCT_WAN_RECOVERY") != "" || os.Getenv("IRVIO_BSE_PRODUCT_WAN_CONNECTING") != "" {
		if cycles != 1 || os.Getenv("IRVIO_BSE_PRODUCT_WAN_PROBE") != "1" {
			t.Fatal("recovery lab requires one cycle and WAN probes")
		}
		limit = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	client, err := localapi.Dial(ctx, localapi.DefaultSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 40*time.Second)
		defer stop()
		if records, err := client.GetRecentLogs(cleanup, localapi.MaxLogTailRecords); err == nil {
			for _, record := range records.Records {
				t.Logf("daemon: %v", record)
			}
		}
		if err := client.Disconnect(cleanup); err != nil {
			t.Error("disconnect", err)
			return
		}
		status, err := client.GetStatus(cleanup)
		if err != nil || status.GetState() != localv1.ConnectionState_CONNECTION_STATE_DISCONNECTED {
			t.Error("cleanup not idle", status, err)
			return
		}
		if err := client.Shutdown(cleanup); err != nil {
			t.Error("shutdown", err)
		}
	}()
	status, err := client.GetStatus(ctx)
	if err != nil || status.GetState() != localv1.ConnectionState_CONNECTION_STATE_DISCONNECTED {
		t.Fatal("initial state", status, err)
	}
	probe, err := net.DialTimeout("tcp4", "198.51.100.2:18080", time.Second)
	if err == nil {
		probe.Close()
		t.Fatal("probe already reachable before CONNECT")
	}
	bundle, err := productbootstrap.FromMultiaddrs([]string{fixture.Bootstrap}, uint64(time.Now().UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	code, err := productbootstrap.Encode(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ImportBootstrapBundle(ctx, code); err != nil {
		t.Fatal("import", err)
	}
	if _, err := client.GetAvailableCountries(ctx, true); err != nil {
		t.Fatal("discovery", err)
	}
	privateTarget := ""
	if invitationPath := os.Getenv("IRVIO_BSE_PRIVATE_INVITATION"); invitationPath != "" {
		invitation, err := os.ReadFile(invitationPath)
		if err != nil {
			t.Fatal(err)
		}
		result, err := client.PrivateCommand(ctx, &localv1.PrivateCommand{Action: localv1.PrivateAction_PRIVATE_ACTION_IMPORT_INVITATION, InvitationLink: strings.TrimSpace(string(invitation)), Name: "BSE lab friend"})
		if err != nil {
			t.Fatal("private import", err)
		}
		privateTarget = result.GetTargetPeerId()
		if privateTarget == "" {
			t.Fatal("missing private target")
		}
		if _, err := client.PrivateCommand(ctx, &localv1.PrivateCommand{Action: localv1.PrivateAction_PRIVATE_ACTION_RESUME_ENROLLMENT, PeerId: privateTarget}); err != nil {
			t.Fatal("private enrollment", err)
		}
		status, err = client.GetStatus(ctx)
		if err != nil || status.GetState() != localv1.ConnectionState_CONNECTION_STATE_DISCONNECTED {
			t.Fatal("enrollment unexpectedly connected", status, err)
		}
	}
	sampleBSEProductResources(t, 0)
	probeBSEProductWAN(t, ctx, client, "idle-before-connect", true, localv1.ConnectionState_CONNECTION_STATE_DISCONNECTED)
	prepareBSEConnectingProbe(t, ctx, privateTarget)
	for cycle := 1; cycle <= cycles; cycle++ {
		cycleLimit := 100 * time.Second
		if os.Getenv("IRVIO_BSE_PRODUCT_WAN_CONNECTING") != "" {
			cycleLimit = 180 * time.Second
		}
		cycleCtx, stopCycle := context.WithTimeout(ctx, cycleLimit)
		defer stopCycle()
		if privateTarget != "" {
			if _, err := client.PrivateCommand(cycleCtx, &localv1.PrivateCommand{Action: localv1.PrivateAction_PRIVATE_ACTION_CONNECT, PeerId: privateTarget}); err != nil {
				stopCycle()
				t.Fatal("private connect", err)
			}
		} else if err := client.Connect(cycleCtx, "DE"); err != nil {
			stopCycle()
			t.Fatal("global connect", err)
		}
		if os.Getenv("IRVIO_BSE_PRODUCT_WAN_CONNECTING") != "" {
			probeBSEProductWAN(t, cycleCtx, client, "connecting", false, localv1.ConnectionState_CONNECTION_STATE_CONNECTING)
		}
		for {
			status, err = client.GetStatus(cycleCtx)
			if err != nil {
				t.Fatal(err)
			}
			if status.GetState() == localv1.ConnectionState_CONNECTION_STATE_CONNECTED {
				break
			}
			select {
			case <-cycleCtx.Done():
				t.Fatal("connection deadline", status)
			case <-time.After(500 * time.Millisecond):
			}
		}
		if privateTarget != "" {
			if status.GetPrivateTargetPeerId() != privateTarget || status.GetPrivateHostingWanted() || status.GetCountryCode() != "" {
				t.Fatal("wrong private intent", status)
			}
		} else if status.GetConnection().GetExitCountryCode() != "DE" {
			t.Fatal("wrong country", status)
		}
		transport := &http.Transport{Proxy: nil}
		defer transport.CloseIdleConnections()
		request, err := http.NewRequestWithContext(cycleCtx, "GET", fixture.HTTP, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(request)
		if err != nil {
			t.Fatal("BSE user-plane HTTP", err)
		}
		defer response.Body.Close()
		var result struct {
			Success bool   `json:"success"`
			Source  string `json:"observed_source"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(nil, response.Body, 4096)).Decode(&result); err != nil {
			t.Fatal(err)
		}
		ip, _, err := net.SplitHostPort(result.Source)
		if response.StatusCode != 200 || !result.Success || err != nil || ip != fixture.Egress {
			t.Fatal("wrong egress", result, err)
		}
		response.Body.Close()
		transport.CloseIdleConnections()
		if value := os.Getenv("IRVIO_BSE_UDP_PROBES"); value != "" {
			count, err := strconv.Atoi(value)
			if err != nil || count < 1 || count > 1024 {
				t.Fatal("IRVIO_BSE_UDP_PROBES must be 1..1024")
			}
			probeBSEUDP(cycleCtx, t, count, cycle)
			if os.Getenv("IRVIO_BSE_ADAPTIVE_STUDY") == "1" {
				for sample := 0; sample < 12; sample++ {
					select {
					case <-cycleCtx.Done():
						t.Fatal(cycleCtx.Err())
					case <-time.After(time.Second):
					}
					probeBSEUDP(cycleCtx, t, 64, cycle)
				}
			}
		}
		stopCycle()
		t.Logf("WINDOWS_LINUX_BSE_CONNECTED cycle=%d private=%t user_http=true observed_egress=%s", cycle, privateTarget != "", ip)
		probeBSEProductWAN(t, ctx, client, "connected", false, localv1.ConnectionState_CONNECTION_STATE_CONNECTED)
		verifyBSEProductWANRecovery(t, ctx, client, privateTarget, fixture.HTTP)
		verifyBSEGlobalHost(t, ctx, client, fixture.HTTP)
		if err := client.Disconnect(ctx); err != nil {
			t.Fatal("cycle disconnect", cycle, err)
		}
		status, err = client.GetStatus(ctx)
		if err != nil || status.GetState() != localv1.ConnectionState_CONNECTION_STATE_DISCONNECTED {
			t.Fatal("cycle not idle", cycle, status, err)
		}
		sampleBSEProductResources(t, cycle)
		probeBSEProductWAN(t, ctx, client, "after-disconnect", true, localv1.ConnectionState_CONNECTION_STATE_DISCONNECTED)
	}
}

func probeBSEUDP(ctx context.Context, t *testing.T, count, cycle int) {
	t.Helper()
	measureNow := func() time.Time {
		now, err := bseclock.Now()
		if err != nil {
			t.Fatal("UDP measurement clock", err)
		}
		return now
	}
	window := 1
	if value := os.Getenv("IRVIO_BSE_UDP_WINDOW"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 64 {
			t.Fatal("IRVIO_BSE_UDP_WINDOW must be 1..64")
		}
		window = parsed
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "udp4", "198.51.100.2:18082")
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	payload, response := make([]byte, 1200), make([]byte, 1201)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	directional := os.Getenv("IRVIO_BSE_UDP_DIRECTIONAL") == "1"
	if directional {
		copy(payload[16:24], "BSEORD01")
	}
	type arrival struct{ rank, sequence uint64 }
	var arrivals []arrival
	reverseReordered, highestRank := 0, -1
	seenRanks := make([]bool, count)
	var latencies []time.Duration
	lost, duplicates, late, reordered, highest := 0, 0, 0, 0, -1
	seen := make([]bool, count)
	begins := make([]time.Time, count)
	started := measureNow()
	for base := 0; base < count; base += window {
		if ctx.Err() != nil {
			t.Fatal("UDP study context", ctx.Err())
		}
		limit := min(base+window, count)
		// Network deadlines remain in Go's clock domain, not the private QPC epoch.
		deadline := time.Now().Add(250 * time.Millisecond)
		if outer, ok := ctx.Deadline(); ok && outer.Before(deadline) {
			deadline = outer
		}
		if err := connection.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		for sequence := base; sequence < limit; sequence++ {
			binary.LittleEndian.PutUint64(payload, uint64(sequence))
			begins[sequence] = measureNow()
			if n, err := connection.Write(payload); err != nil || n != len(payload) {
				t.Fatal("UDP write", n, err)
			}
		}
		received := 0
		for received < limit-base {
			n, err := connection.Read(response)
			arrived := measureNow()
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				lost += limit - base - received
				break
			}
			if err != nil {
				t.Fatal("UDP read", err)
			}
			compareFrom := 8
			if directional {
				compareFrom = 16
			}
			if n != len(payload) || !bytes.Equal(response[compareFrom:n], payload[compareFrom:]) {
				t.Fatal("UDP payload corruption", base, n)
			}
			sequence := binary.LittleEndian.Uint64(response)
			if sequence >= uint64(limit) {
				t.Fatal("UDP unsent sequence", sequence, limit)
			}
			if seen[sequence] {
				duplicates++
				continue
			}
			seen[sequence] = true
			if directional {
				rank := binary.LittleEndian.Uint64(response[8:16])
				if rank >= uint64(count) || seenRanks[rank] {
					t.Fatal("invalid oracle arrival rank", rank)
				}
				seenRanks[rank] = true
				if int(rank) < highestRank {
					reverseReordered++
				} else {
					highestRank = int(rank)
				}
				arrivals = append(arrivals, arrival{rank, sequence})
			}
			if sequence < uint64(base) {
				late++
				continue
			}
			if int(sequence) < highest {
				reordered++
			} else {
				highest = int(sequence)
			}
			latencies = append(latencies, arrived.Sub(begins[sequence]))
			received++
		}
	}
	elapsed := measureNow().Sub(started)
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	if len(latencies) == 0 {
		t.Fatal("no UDP echoes", count)
	}
	t.Logf("BSE_UDP_STUDY cycle=%d window=%d sent=%d received=%d timeout=%d duplicate=%d late=%d reordered=%d payload_bytes=1200 elapsed=%s rtt_min=%s rtt_median=%s rtt_p95=%s rtt_max=%s",
		cycle, window, count, len(latencies), lost, duplicates, late, reordered, elapsed, latencies[0], latencies[len(latencies)/2], latencies[(95*len(latencies)-1)/100], latencies[len(latencies)-1])
	if lost != 0 {
		t.Errorf("UDP missing/late echoes: %d/%d within 250ms", lost, count)
	}
	if directional {
		sort.Slice(arrivals, func(i, j int) bool { return arrivals[i].rank < arrivals[j].rank })
		forwardReordered, highestSequence := 0, -1
		for _, item := range arrivals {
			if int(item.sequence) < highestSequence {
				forwardReordered++
			} else {
				highestSequence = int(item.sequence)
			}
		}
		t.Logf("BSE_UDP_DIRECTIONS cycle=%d observed=%d forward_reordered=%d return_reordered=%d complete=%t", cycle, len(arrivals), forwardReordered, reverseReordered, len(arrivals) == count)
	}
}
