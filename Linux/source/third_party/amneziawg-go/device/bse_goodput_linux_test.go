// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

type goodputSingleDatagramBind struct{ conn.Bind }

func (b goodputSingleDatagramBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, p := range bufs {
		if err := b.Bind.Send([][]byte{p}, ep); err != nil {
			return err
		}
	}
	return nil
}

func TestBSEShapedGoodput(t *testing.T) {
	if os.Getenv("IRVIO_BSE_SHAPED_STUDY") != "1" {
		t.Skip("isolated netns with 8mbit loopback TBF required")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self == init {
		t.Fatal("refusing host network namespace", err)
	}
	qdisc, err := exec.Command("tc", "-j", "qdisc", "show", "dev", "lo").Output()
	if err != nil {
		t.Fatal(err)
	}
	var q []struct {
		Kind    string
		Options struct{ Rate uint64 }
	}
	if err = json.Unmarshal(qdisc, &q); err != nil {
		t.Fatal(err)
	}
	shaped := false
	for _, v := range q {
		shaped = shaped || v.Kind == "tbf" && v.Options.Rate == 1000000
	}
	if !shaped {
		t.Fatalf("wrong qdisc: %s", qdisc)
	}
	for _, mode := range []string{"core", "framing", "scheduler"} {
		t.Run(mode, func(t *testing.T) { runBSEShapedGoodput(t, mode) })
	}
}

func runBSEShapedGoodput(t *testing.T, mode string) {
	var extra []string
	if mode != "core" {
		extra = []string{"s1", "16", "s2", "16", "s3", "16", "s4", "25", "header_protection_key", strings.Repeat("11", 32)}
	}
	cfg, endpoints := genConfigs(t, extra...)
	domain, err := bse.NewHighResolutionSendDomain(1000000)
	if err != nil {
		t.Fatal(err)
	}
	caps, _ := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	profile := BSEConfig{Domain: domain, LocalRX: caps, OuterMTU: 1400}
	if mode == "scheduler" {
		m := bse.ModeProfile{MinSlots: 2, MaxSlots: 4, MinInterval: 100 * time.Microsecond, MaxInterval: 250 * time.Microsecond, MinOuterBytes: 128, MaxOuterBytes: 1400}
		profile.ControlledScheduler = true
		profile.ModePolicy = bse.ModePolicy{ActivityWindow: 100 * time.Millisecond, BulkQueueBytes: 16 * 1024}
		profile.Schedule = bse.ScheduleProfile{Active: m, Bulk: m, MaxHold: time.Millisecond}
	}
	var pair testPair
	for i := range pair {
		p := &pair[i]
		p.tun = tuntest.NewChannelTUN()
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		bind := goodputSingleDatagramBind{conn.NewDefaultBind()}
		logger := NewLogger(LogLevelSilent, "goodput")
		if mode == "core" {
			p.dev = NewDevice(p.tun.TUN(), bind, logger)
			err = p.dev.IpcSet(cfg[i])
		} else {
			p.dev, err = NewDeviceConfigured(p.tun.TUN(), bind, logger, cfg[i], &profile)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.dev.Close)
		if err = p.dev.Up(); err != nil {
			t.Fatal(err)
		}
		endpoints[i^1] = fmt.Sprintf(endpoints[i^1], p.dev.net.port)
	}
	for i := range pair {
		if err = pair[i].dev.IpcSet(endpoints[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err = pair[0].dev.LookupPeer(pair[1].dev.staticIdentity.publicKey).SendHandshakeInitiation(false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
	var start time.Time
	accountBefore := domain.ObserveAccounting(func() { start = time.Now() })
	finish := start.Add(5 * time.Second)
	done := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(done) }) }
	t.Cleanup(stop)
	result := make(chan [4]uint64, 1)
	latencies := make([]time.Duration, 0, 10000)
	go func() {
		seen := map[uint64]bool{}
		var counts [4]uint64
		var high uint64
		for {
			select {
			case p := <-pair[1].tun.Inbound:
				if len(p) != 1200 {
					counts[3]++
					continue
				}
				seq := binary.BigEndian.Uint64(p[20:28])
				if seen[seq] {
					counts[1]++
					continue
				}
				seen[seq] = true
				if seq < high {
					counts[2]++
				}
				if seq > high {
					high = seq
				}
				counts[0]++
				latencies = append(latencies, time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(p[28:36])))))
			case <-done:
				result <- counts
				return
			}
		}
	}()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	var offered uint64
	for time.Now().Before(finish) {
		<-ticker.C
		for burst := 0; burst < 3; burst++ {
			p := make([]byte, 1200)
			p[0] = 0x45
			binary.BigEndian.PutUint16(p[2:4], 1200)
			copy(p[12:16], pair[0].ip.AsSlice())
			copy(p[16:20], pair[1].ip.AsSlice())
			binary.BigEndian.PutUint64(p[20:28], offered)
			binary.BigEndian.PutUint64(p[28:36], uint64(time.Now().UnixNano()))
			select {
			case pair[0].tun.Outbound <- p:
				offered++
			case <-time.After(time.Second):
				t.Fatal("source TUN blocked")
			}
		}
	}
	time.Sleep(250 * time.Millisecond)
	elapsed := time.Since(start)
	stop()
	counts := <-result
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	if counts[0] == 0 || counts[1] != 0 || counts[3] != 0 {
		t.Fatal("invalid delivery", counts)
	}
	stats := pair[0].dev.BSEStats()
	accountAfter := domain.Accounting()
	if accountAfter.Faulted || accountAfter.Overflow {
		t.Fatal("budget accounting fault", accountAfter)
	}
	spent := float64(accountAfter.SpentHundredths-accountBefore.SpentHundredths) / 100
	holding := float64(accountAfter.HoldingHundredths-accountBefore.HoldingHundredths) / 100
	t.Logf("BSE_GOODPUT_ACCOUNT mode=%s spent_bytes=%.2f holding_equivalent=%.2f", mode, spent, holding)
	t.Logf("BSE_GOODPUT mode=%s ip_bytes=1200 offered=%d delivered=%d duplicate=%d reordered=%d elapsed_ms=%.3f useful_mbit_s=%.6f p50_ms=%.3f p95_ms=%.3f stats=%+v holding=%+v", mode, offered, counts[0], counts[1], counts[2], float64(elapsed)/float64(time.Millisecond), float64(counts[0]*1200*8)/elapsed.Seconds()/1e6, float64(latencies[len(latencies)/2])/float64(time.Millisecond), float64(latencies[(len(latencies)-1)*95/100])/float64(time.Millisecond), stats, domain.HoldingStats())
	if mode == "scheduler" && stats.ScheduledBatches == 0 {
		t.Fatal("scheduler not exercised")
	}
	qdisc, _ := exec.Command("tc", "-s", "-j", "qdisc", "show", "dev", "lo").Output()
	t.Logf("BSE_GOODPUT_QDISC %s", qdisc)
}
