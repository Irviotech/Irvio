// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestBSEConfiguredDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{handshakeFirst: true})
}

func TestBSEScheduledDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true})
}

func TestBSEHeldDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, held: true})
}

func TestBSEExitDeviceUDP(t *testing.T) {
	for _, size := range []int{120, 280} {
		t.Run(fmt.Sprint(size), func(t *testing.T) { runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, exitSize: size}) })
	}
}

func TestBSEDeadlineDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, held: true, deadline: true})
}

func TestBSEAutomaticDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true})
}

func TestBSEDeclinedScheduleDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, declineSchedule: true})
}

func TestBSEAutomaticMultiSlotDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true})
}

func TestBSEAutomaticAppendDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, appendQueue: true})
}

func TestBSEAutomaticFragmentAppendDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, appendQueue: true, fragmentSlots: true})
}

func TestBSEAutomaticReopenDeviceUDP(t *testing.T) {
	for _, fragmented := range []bool{false, true} {
		t.Run(fmt.Sprint(fragmented), func(t *testing.T) {
			runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, appendQueue: true, reopenQueue: true, fragmentSlots: fragmented})
		})
	}
}

func TestBSEAutomaticFragmentDeviceUDP(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprint(deadline), func(t *testing.T) {
			runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, fragmentSlots: true, fragmentDeadline: deadline})
		})
	}
}

func TestBSEDefaultHoldDeviceUDP(t *testing.T) {
	if os.Getenv("IRVIO_BSE_TIMING_STUDY") != "1" {
		t.Skip("set IRVIO_BSE_TIMING_STUDY=1 for the real-clock 1ms acceptance study")
	}
	for _, fragmented := range []bool{false, true} {
		t.Run(fmt.Sprint(fragmented), func(t *testing.T) {
			runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, fragmentSlots: fragmented, defaultHold: true})
		})
	}
}

func TestBSEIdleDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, idle: true})
}

func TestBSEStreamDeviceUDP(t *testing.T) {
	if os.Getenv("IRVIO_BSE_STREAM_STUDY") != "1" {
		t.Skip("set IRVIO_BSE_STREAM_STUDY=1 for bounded mixed-packet stream study")
	}
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, defaultHold: true, stream: true})
}

func TestBSEIPv6StreamDeviceUDP(t *testing.T) {
	if os.Getenv("IRVIO_BSE_STREAM_STUDY") != "1" {
		t.Skip("set IRVIO_BSE_STREAM_STUDY=1 for IPv6 transport accounting study")
	}
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, defaultHold: true, stream: true, streamBurst: 32, outerIPv6: true})
}

func TestBSEBurstPressureDeviceUDP(t *testing.T) {
	if os.Getenv("IRVIO_BSE_STREAM_STUDY") != "1" {
		t.Skip("set IRVIO_BSE_STREAM_STUDY=1 for bounded burst pressure study")
	}
	for _, burst := range []int{32, 64} {
		t.Run(fmt.Sprint(burst), func(t *testing.T) {
			runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, multiSlot: true, defaultHold: true, stream: true, streamBurst: burst})
		})
	}
}

func TestBSERequiredDeviceUDP(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprint(missing), func(t *testing.T) {
			runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, required: true, missingCaps: missing})
		})
	}
}

func TestBSECoverCatalogDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, required: true, cover: true})
}

func TestBSECoverCatalogRekeyDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, required: true, cover: true, catalogRekey: true})
}

func TestBSEUpstreamHPDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, automatic: true, required: true, upstreamHP: true})
}

func TestBSEUpstreamHPCookieDeviceUDP(t *testing.T) {
	runBSEConfiguredDeviceUDP(t, bseUDPOptions{scheduled: true, upstreamHP: true, cookies: true})
}

type bseUDPOptions struct {
	slotTrace                                  *bseSlotTrace
	peerCeiling                                int
	highResolutionClock                        bool
	outerIPv6                                  bool
	handshakeFirst                             bool
	reopenQueue                                bool
	appendQueue                                bool
	declineSchedule                            bool
	stream                                     bool
	streamBurst                                int
	defaultHold                                bool
	fragmentDeadline                           bool
	fragmentSlots                              bool
	multiSlot                                  bool
	cookies                                    bool
	upstreamHP                                 bool
	cover                                      bool
	catalogRekey                               bool
	required, missingCaps                      bool
	scheduled, held, deadline, automatic, idle bool
	exitSize                                   int
}

func runBSEConfiguredDeviceUDP(t *testing.T, options bseUDPOptions) {
	scheduled, held, deadline, exitSize := options.scheduled, options.held, options.deadline, options.exitSize
	// Public fixture key, used only on loopback test endpoints.
	cfg, endpoints := genConfigs(t, "s1", "16", "s2", "16", "s3", "16", "s4", "25", "header_protection_key", strings.Repeat("11", 32))
	if options.slotTrace != nil && os.Getenv("IRVIO_BSE_TRACE_PEER_IP") != "" {
		ip, err := netip.ParseAddr(os.Getenv("IRVIO_BSE_TRACE_PEER_IP"))
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			t.Fatal("trace relay must be an isolated private IPv4 address")
		}
		for i := range endpoints {
			endpoints[i] = strings.ReplaceAll(endpoints[i], "127.0.0.1:", ip.String()+":")
		}
	}
	outerMTU := 256
	if options.outerIPv6 {
		outerMTU += 20
		for i := range endpoints {
			endpoints[i] = strings.ReplaceAll(endpoints[i], "127.0.0.1:", "[::1]:")
		}
	}
	if options.cookies {
		for i := range cfg {
			cfg[i] = "rekey_timeout=1\n" + cfg[i]
		}
	}
	if options.upstreamHP {
		cfg[1] = strings.ReplaceAll(cfg[1], "header_protection_key="+strings.Repeat("11", 32), "header_protection_key="+strings.Repeat("22", 32))
	}
	domain, err := bse.NewSendDomain(1_000_000, time.Now())
	if options.highResolutionClock {
		domain, err = bse.NewHighResolutionSendDomain(1_000_000)
	}
	if err != nil {
		t.Fatal(err)
	}
	local, _ := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	profile := BSEConfig{LocalRX: local, OuterMTU: outerMTU, OuterIPv6: options.outerIPv6, Domain: domain}
	if options.required {
		body := make([]byte, 32)
		body[0], body[3], body[5], body[7], body[9], body[10], body[29] = 1, 1, 1, 1, 22, 9, 1
		binary.BigEndian.PutUint16(body[30:], 1000)
		capability, err := bse.ParseCapabilities(body)
		if err != nil {
			t.Fatal(err)
		}
		profile.RequiredTxFeatures = capability
		if !options.missingCaps {
			profile.LocalRX = capability
		}
	}
	if scheduled {
		profile.ModePolicy = bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024}
	}
	if options.automatic {
		mode := bse.ModeProfile{MinSlots: 2, MaxSlots: 2, MinInterval: 4 * time.Millisecond, MaxInterval: 4 * time.Millisecond, MinOuterBytes: uint32(outerMTU), MaxOuterBytes: uint32(outerMTU)}
		if options.multiSlot {
			mode.MinSlots, mode.MaxSlots, mode.MinInterval, mode.MaxInterval = 3, 3, 2*time.Millisecond, 2*time.Millisecond
		}
		if options.appendQueue {
			mode.MinInterval, mode.MaxInterval = 3*time.Millisecond, 3*time.Millisecond
			if options.fragmentSlots {
				mode.MinSlots, mode.MaxSlots, mode.MinInterval, mode.MaxInterval = 5, 5, 1500*time.Microsecond, 1500*time.Microsecond
			}
		}
		if options.fragmentDeadline {
			mode.MinInterval, mode.MaxInterval = 6*time.Millisecond, 6*time.Millisecond
		}
		profile.Schedule = bse.ScheduleProfile{MaxHold: 8 * time.Millisecond, Active: mode, Bulk: mode}
		if options.defaultHold {
			mode.MinInterval, mode.MaxInterval = 250*time.Microsecond, 250*time.Microsecond
			profile.Schedule = bse.ScheduleProfile{MaxHold: time.Millisecond, Active: mode, Bulk: mode}
		}
		profile.ControlledScheduler = true
	}
	if options.idle {
		profile.ModePolicy.AllowIdle = true
		profile.Schedule.Idle = bse.ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: 4 * time.Millisecond, MaxInterval: 4 * time.Millisecond, MinOuterBytes: 256, MaxOuterBytes: 256}
		profile.Schedule.IdleBytesPerSecond = 10000
		if err := domain.ConfigureIdle(profile.Schedule.IdleBytesPerSecond, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if options.cover {
		catalog, _ := profile.LocalRX.Catalog()
		policy, err := bse.NewCoverPolicy(catalog, 1000, []bse.CoverProfileLimit{{ID: 7, MaxDurationMS: 1000}}, 100*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		alias := profile.Schedule
		alias.Active.MinSlots, alias.Active.MaxSlots = 1, 1
		alias.Active.MinOuterBytes, alias.Active.MaxOuterBytes = 240, 240
		policy, err = policy.WithSchedules([]bse.CoverSchedule{{ID: 7, Profile: alias}})
		if err != nil {
			t.Fatal(err)
		}
		profile.CoverPolicy = policy
	}
	var pair testPair
	var wireBinds [2]*bseWireOrderBind
	for i := range pair {
		p := &pair[i]
		p.tun = tuntest.NewChannelTUN()
		if options.upstreamHP {
			<-p.tun.TUN().Events()
		}
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		var bind conn.Bind = conn.NewDefaultBind()
		if options.slotTrace != nil && i == 0 {
			bind = &bseTraceBind{Bind: bind, trace: options.slotTrace}
		}
		if options.peerCeiling != 0 && i == 0 {
			bounded := &bseCeilingBind{Bind: bind, limit: options.peerCeiling}
			bind = bounded
			t.Cleanup(func() {
				if bounded.oversized.Load() != 0 {
					t.Error("oversized datagram submitted to peer bind")
				}
			})
		}
		if options.stream {
			wireBinds[i] = &bseWireOrderBind{Bind: bind}
			bind = wireBinds[i]
		}
		p.dev, err = NewDeviceConfigured(p.tun.TUN(), bind, NewLogger(LogLevelError, "BSE-config"), cfg[i], &profile)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.dev.Close)
		if options.peerCeiling != 0 && i == 0 {
			for key := range p.dev.peers.keyMap {
				p.dev.RemovePeer(key)
				if _, err := p.dev.NewPeerWithBSELimit(key, HeaderCipherKey{}, options.peerCeiling); err != nil {
					t.Fatal(err)
				}
				break
			}
			_, peerConfig, ok := strings.Cut(cfg[i], "public_key=")
			if !ok {
				t.Fatal("missing fixture peer")
			}
			if err := p.dev.IpcSet("public_key=" + peerConfig); err != nil {
				t.Fatal(err)
			}
		}
		if options.cookies && i == 0 {
			p.dev.rate.underLoadUntil.Store(time.Now().Add(time.Minute).UnixNano())
		}
		if options.upstreamHP && i == 0 {
			var hp HeaderCipherKey
			for j := range hp {
				hp[j] = 0x22
			}
			for key := range p.dev.peers.keyMap {
				if err := p.dev.ConfigureUpstreamHP(key, hp); err != nil {
					t.Fatal(err)
				}
			}
		}
		added, err := p.dev.NewPeer(NoisePublicKey{9})
		if err != nil {
			t.Fatal(err)
		}
		if !added.keypairs.bseLocal.Valid() || added.keypairs.bseOuterLimit != profile.OuterMTU {
			t.Fatal("new peer missed required profile")
		}
		if scheduled && added.bseMode.Load() == nil {
			t.Fatal("new peer missed mode controller")
		}
		if added.bseScheduler.profile != profile.Schedule {
			t.Fatal("new peer missed schedule")
		}
		if err := p.dev.ConfigureBSE(profile); err == nil {
			t.Fatal("profile overwritten")
		}
		if err := p.dev.Up(); err != nil {
			t.Fatal(err)
		}
		if err := p.dev.ConfigureBSE(profile); err == nil {
			t.Fatal("live reconfiguration accepted")
		}
		endpoints[i^1] = fmt.Sprintf(endpoints[i^1], p.dev.net.port)
	}
	for i := range pair {
		if err := pair[i].dev.IpcSet(endpoints[i]); err != nil {
			t.Fatal(err)
		}
	}
	if scheduled || options.handshakeFirst {
		peers := [2]*Peer{pair[0].dev.LookupPeer(pair[1].dev.staticIdentity.publicKey), pair[1].dev.LookupPeer(pair[0].dev.staticIdentity.publicKey)}
		initiator := peers[0]
		if options.cookies {
			initiator = peers[1]
		}
		if err := initiator.SendHandshakeInitiation(false); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for _, peer := range peers {
			for {
				key := peer.keypairs.Current()
				if key != nil && key.bseCaps != nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("scheduled fixture handshake not confirmed")
				}
				time.Sleep(time.Millisecond)
			}
		}
		// Four initial fragment frames plus two scheduled frames, before useful data exists.
		if options.cookies {
			initiator.cookieGenerator.RLock()
			received := !initiator.cookieGenerator.mac2.cookieSet.IsZero()
			initiator.cookieGenerator.RUnlock()
			if !received {
				t.Fatal("forced load did not exercise cookie response")
			}
		}
		readyCost := uint64(6 * profile.OuterMTU)
		if held || options.automatic {
			readyCost += 8000
		}
		for {
			delay, err := domain.RetryDelayNow(readyCost)
			if err != nil {
				t.Fatal(err)
			}
			if delay == 0 {
				break
			}
			if time.Now().Add(delay).After(deadline) {
				t.Fatal("scheduled fixture budget not ready")
			}
			time.Sleep(delay)
		}
	}
	if options.required {
		deadline := time.Now().Add(5 * time.Second)
		for i := range pair {
			peer := pair[i].dev.allowedips.Lookup(pair[i^1].ip.AsSlice())
			if options.missingCaps {
				packet := make([]byte, 120)
				packet[0], packet[12], packet[15], packet[16], packet[19] = 0x45, 1, byte(i+1), 1, byte((i^1)+1)
				binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
				select {
				case pair[i].tun.Outbound <- packet:
				case <-time.After(time.Second):
					t.Fatal("TUN blocked")
				}
				for pair[i].dev.BSEStats().FeatureUnconfirmedPackets == 0 {
					if time.Now().After(deadline) {
						t.Fatal("missing FEATURE_UNCONFIRMED diagnostic")
					}
					time.Sleep(time.Millisecond)
				}
				if peer.keypairs.Current().bseCaps.CanSendUseful() != bse.ErrFeatureUnconfirmed {
					t.Fatal("unconfirmed requirement bypass")
				}
				failure := pair[i].dev.BSEStats().LastFeatureFailure
				context := peer.keypairs.Current().bseReceive
				if failure.PeerGeneration != context.peerID || failure.KeyGeneration != context.generation || failure.Reason != "PEER_CAPS_NOT_RECEIVED" {
					t.Fatal("missing exact key diagnostic", failure)
				}
			} else {
				for peer.keypairs.Current().bseCaps.CanSendUseful() != nil {
					if time.Now().After(deadline) {
						t.Fatal("mutual required features deadlocked RX_CAPS")
					}
					time.Sleep(time.Millisecond)
				}
			}
		}
		if options.missingCaps {
			for i := range pair {
				select {
				case <-pair[i].tun.Inbound:
					t.Fatal("unconfirmed useful data delivered")
				case <-time.After(25 * time.Millisecond):
				}
			}
			return
		}
	}
	if options.declineSchedule {
		for i := range pair {
			peer := pair[i].dev.allowedips.Lookup(pair[i^1].ip.AsSlice())
			peer.stopBSEScheduler()
		}
	}
	for i := range pair {
		packet := make([]byte, 200)
		if options.automatic {
			packet = make([]byte, 120)
		}
		if options.declineSchedule {
			packet = make([]byte, 280)
		}
		packet[0], packet[12], packet[15], packet[16], packet[19] = 0x45, 1, byte(i+1), 1, byte((i^1)+1)
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		select {
		case pair[i].tun.Outbound <- packet:
		case <-time.After(15 * time.Second):
			t.Fatal("TUN send blocked")
		}
		select {
		case got := <-pair[i^1].tun.Inbound:
			if !bytes.Equal(got, packet) {
				t.Fatal("configured BSE payload changed")
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("configured BSE timeout: sender=%+v receiver=%+v holding=%+v", pair[i].dev.BSEStats(), pair[i^1].dev.BSEStats(), domain.HoldingStats())
		}
	}
	if options.declineSchedule {
		for i := range pair {
			stats := pair[i].dev.BSEStats()
			if stats.ScheduledBatches != 0 || stats.BudgetRejectedUsefulDatagrams != 0 {
				t.Fatal("declined schedule did not use ordinary budgeted fallback", stats)
			}
			select {
			case <-pair[i].tun.Inbound:
				t.Fatal("fallback duplicated user packet")
			case <-time.After(25 * time.Millisecond):
			}
		}
		state, err := domain.StateNow()
		if err != nil || state.ReservedHundredths != 0 {
			t.Fatal("fallback retained schedule reservation", state, err)
		}
		return
	}
	if options.stream {
		burst := options.streamBurst
		if burst == 0 {
			burst = 8
		}
		if burst < 1 || burst > 64 || 320%burst != 0 {
			t.Fatal("invalid bounded stream burst", burst)
		}
		accountBefore := domain.ObserveAccounting(func() {
			for _, bind := range wireBinds {
				bind.start()
			}
		})
		started := time.Now()
		t.Logf("BSE_STREAM_HOLDING_BASELINE %+v", domain.HoldingStats())
		var reordered [2]int
		for round := 0; round < 320/burst; round++ {
			for i := range pair {
				packets := make([][]byte, burst)
				for j := range packets {
					size := 120
					if j%2 != 0 {
						size = 280
					}
					packet := make([]byte, size)
					packet[0], packet[12], packet[15], packet[16], packet[19] = 0x45, 1, byte(i+1), 1, byte((i^1)+1)
					binary.BigEndian.PutUint16(packet[2:4], uint16(size))
					binary.BigEndian.PutUint32(packet[20:24], uint32(round*2*burst+i*burst+j))
					packets[j] = packet
				}
				sent, received := 0, 0
				highest := -1
				seen := make(map[uint32]bool)
				timer := time.NewTimer(2 * time.Second)
				for received < len(packets) {
					var outbound chan []byte
					var next []byte
					if sent < len(packets) {
						outbound, next = pair[i].tun.Outbound, packets[sent]
					}
					select {
					case outbound <- next:
						sent++
					case got := <-pair[i^1].tun.Inbound:
						if len(got) < 24 {
							t.Fatal("short stream packet")
						}
						id := binary.BigEndian.Uint32(got[20:24])
						index := int(id) - (round*2*burst + i*burst)
						if index < 0 || index >= len(packets) || seen[id] || !bytes.Equal(got, packets[index]) {
							t.Fatalf("unexpected/duplicate/corrupt stream packet: round=%d direction=%d id=%d", round, i, id)
						}
						seen[id] = true
						if index < highest {
							reordered[i]++
						} else {
							highest = index
						}
						received++
					case <-timer.C:
						t.Fatalf("stream timeout round=%d direction=%d sent=%d received=%d sender=%+v receiver=%+v holding=%+v", round, i, sent, received, pair[i].dev.BSEStats(), pair[i^1].dev.BSEStats(), domain.HoldingStats())
					}
				}
				timer.Stop()
				time.Sleep(time.Duration(burst) * 5 * time.Millisecond)
			}
		}
		for i := range pair {
			select {
			case <-pair[i].tun.Inbound:
				t.Fatal("trailing duplicate stream packet")
			case <-time.After(25 * time.Millisecond):
			}
		}
		t.Logf("BSE_STREAM packets=640 burst=%d reordered_0_to_1=%d reordered_1_to_0=%d elapsed=%s holding=%+v", burst, reordered[0], reordered[1], time.Since(started), domain.HoldingStats())
		accountAfter := domain.ObserveAccounting(func() {
			for _, bind := range wireBinds {
				bind.stop()
			}
		})
		if accountBefore.Faulted || accountAfter.Faulted || accountBefore.Overflow || accountAfter.Overflow || accountAfter.SpentHundredths < accountBefore.SpentHundredths || accountAfter.HoldingHundredths < accountBefore.HoldingHundredths {
			t.Fatal("invalid accounting interval", accountBefore, accountAfter)
		}
		t.Logf("BSE_STREAM_ACCOUNTING spent_hundredths=%d holding_hundredths=%d", accountAfter.SpentHundredths-accountBefore.SpentHundredths, accountAfter.HoldingHundredths-accountBefore.HoldingHundredths)
		var wireExpense uint64
		for i, bind := range wireBinds {
			wireExpense += bind.inspect(t, pair[i^1].dev, i)
		}
		if wireExpense*100 != accountAfter.SpentHundredths-accountBefore.SpentHundredths {
			t.Fatalf("wire/ledger expenditure mismatch: captured=%d hundredths ledger=%d", wireExpense*100, accountAfter.SpentHundredths-accountBefore.SpentHundredths)
		}
		if reordered != [2]int{} {
			t.Fatal("BSE sender reordered the loopback stream", reordered)
		}
		if stats := domain.HoldingStats(); stats.DroppedPackets != 0 || stats.DroppedBeforeSendPackets != 0 || stats.WatchdogDroppedPackets != 0 {
			t.Fatal("stream retained loss diagnostics", stats)
		}
	}
	if options.cover {
		a := pair[0].dev.allowedips.Lookup(pair[1].ip.AsSlice())
		b := pair[1].dev.allowedips.Lookup(pair[0].ip.AsSlice())
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := a.sendBSECoverHint(ctx, a.keypairs.Current(), profile.CoverPolicy, 7, 1000); err != nil {
			t.Fatal("hint send", err)
		}
		for {
			if _, ok := b.keypairs.Current().bseCaps.PeekHint(time.Now()); ok {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("encrypted hint absent")
			}
			time.Sleep(time.Millisecond)
		}
		key := b.keypairs.Current()
		proposal, err := key.bseCaps.SampleCoverEpisodeNow(profile.Schedule, bse.Active, 100, 256)
		if err != nil || proposal.Slots()[0].OuterBytes != 240 {
			t.Fatal("alias selection", err)
		}
		// Wait for the preceding useful automatic episode to release the controller.
		for {
			state, err := b.bseMode.Load().StateNow()
			if err != nil {
				t.Fatal(err)
			}
			if !state.EpisodeActive {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("preceding schedule stalled")
			}
			time.Sleep(time.Millisecond)
		}
		if err := b.runBSESlots(ctx, key, proposal, nil); err != nil {
			t.Fatal("catalog episode", err)
		}
		if _, ok := key.bseCaps.PeekHint(time.Now()); ok {
			t.Fatal("hint not consumed")
		}
		for i := range pair {
			select {
			case <-pair[i].tun.Inbound:
				t.Fatal("CONTROL or cover delivered to TUN")
			default:
			}
		}
		if options.catalogRekey {
			verifyBSECatalogRekeyUDP(t, &pair, a, b, profile)
		}
		return
	}
	if options.idle {
		var before [2]uint64
		for i := range pair {
			before[i] = pair[i].dev.BSEStats().CompletedSchedules
		}
		deadline := time.Now().Add(4 * time.Second)
		for {
			ready := true
			for i := range pair {
				if pair[i].dev.BSEStats().CompletedSchedules <= before[i]+2 {
					ready = false
				}
				select {
				case <-pair[i].tun.Inbound:
					t.Fatal("Idle delivered useful traffic")
				default:
				}
			}
			if ready {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("Idle did not run on both endpoints")
			}
			time.Sleep(10 * time.Millisecond)
		}
		for i := range pair {
			pair[i].dev.Close()
		}
		state, err := domain.StateNow()
		idle, idleErr := domain.IdleState(time.Now())
		if err != nil || idleErr != nil || state.ReservedHundredths != 0 || idle.ReservedHundredths != 0 {
			t.Fatal(state, idle, err, idleErr)
		}
		for i := range pair {
			if pair[i].dev.BSEStats().BudgetRejectedUsefulDatagrams != 0 {
				t.Fatal("useful budget rejection")
			}
		}
		return
	}
	if options.automatic {
		deadline := time.Now().Add(time.Second)
		for {
			var accepted, completed, failed, expired uint64
			for i := range pair {
				stats := pair[i].dev.BSEStats()
				if stats.BudgetRejectedUsefulDatagrams != 0 {
					t.Fatal("automatic useful rejection", stats)
				}
				accepted += stats.ScheduledBatches
				completed += stats.CompletedSchedules
				failed += stats.FailedSchedules
				expired += stats.ExpiredCoverTails
			}
			if failed != 0 && (!options.defaultHold || options.stream) {
				t.Fatal("automatic worker failed", failed)
			}
			if accepted > 0 && (completed+expired == accepted || options.defaultHold && completed+expired+failed == accepted) {
				if options.stream {
					t.Logf("BSE_STREAM_SCHEDULES accepted=%d completed=%d expired_tails=%d failed=%d", accepted, completed, expired, failed)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("automatic path not completed", accepted, completed, expired, failed)
			}
			time.Sleep(time.Millisecond)
		}
		peer := pair[0].dev.allowedips.Lookup(pair[1].ip.AsSlice())
		for {
			peer.bseScheduler.Lock()
			busy := peer.bseScheduler.active
			peer.bseScheduler.Unlock()
			if !busy {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("worker cleanup stalled")
			}
			time.Sleep(time.Millisecond)
		}
		for {
			reserveTarget := uint64(10000)
			if options.reopenQueue {
				reserveTarget = 30000
			}
			delay, err := domain.RetryDelayNow(reserveTarget)
			if err != nil {
				t.Fatal(err)
			}
			if delay == 0 {
				break
			}
			time.Sleep(delay)
		}
		packet := make([]byte, 120)
		packet[0], packet[12], packet[15], packet[16], packet[19] = 0x45, 1, 1, 1, 2
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		packets := [][]byte{packet}
		if options.fragmentSlots {
			packet = make([]byte, 280)
			packet[0], packet[12], packet[15], packet[16], packet[19] = 0x45, 1, 1, 1, 2
			binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
			packets = [][]byte{packet}
		} else if options.multiSlot {
			second := append([]byte(nil), packet...)
			second[len(second)-1] = 42
			packets = append(packets, second)
		}
		before := pair[0].dev.BSEStats()
		t.Logf("BSE_PROGRESSIVE_BASELINE stats=%+v holding=%+v", pair[0].dev.BSEStats(), domain.HoldingStats())
		if options.appendQueue && options.fragmentSlots {
			second := append([]byte(nil), packet...)
			second[len(second)-1] = 42
			packets = append(packets, second)
		}
		failedBefore := pair[0].dev.BSEStats().FailedSchedules
		holdBefore := domain.HoldingStats()
		started := time.Now()
		rejected := ""
		initial := packets
		if options.appendQueue {
			initial = packets[:1]
		}
		if !peer.tryBSEScheduleObserved(peer.keypairs.Current(), initial, func(stage string) { rejected = stage }) {
			t.Fatalf("stop fixture not admitted: %s holding=%+v stats=%+v", rejected, domain.HoldingStats(), pair[0].dev.BSEStats())
		}
		if options.appendQueue {
			batches := pair[0].dev.BSEStats().ScheduledBatches
			if options.reopenQueue {
				select {
				case got := <-pair[1].tun.Inbound:
					if !bytes.Equal(got, packets[0]) {
						t.Fatal("first batch changed")
					}
				case <-time.After(time.Second):
					t.Fatal("first batch missing")
				}
			}
			until := time.Now().Add(10 * time.Millisecond)
			for !peer.tryBSEScheduleObserved(peer.keypairs.Current(), packets[1:], func(stage string) { rejected = stage }) {
				if options.reopenQueue {
					state, err := domain.StateNow()
					t.Logf("reopen rejected stage=%s budget=%+v err=%v", rejected, state, err)
				}
				if !options.reopenQueue || time.Now().After(until) {
					t.Fatalf("append rejected: %s", rejected)
				}
				time.Sleep(50 * time.Microsecond)
			}
			if pair[0].dev.BSEStats().ScheduledBatches != batches {
				t.Fatal("append started a second episode")
			}
		}
		if options.multiSlot {
			expected := packets
			if options.reopenQueue {
				expected = packets[1:]
			}
			for _, want := range expected {
				select {
				case got := <-pair[1].tun.Inbound:
					if !bytes.Equal(got, want) {
						t.Fatal("progressive payload/order changed")
					}
				case <-time.After(time.Second):
					t.Fatalf("progressive packet missing: sender=%+v holding=%+v", pair[0].dev.BSEStats(), domain.HoldingStats())
				}
			}
			if options.defaultHold {
				holdAfter := domain.HoldingStats()
				t.Logf("BSE_DEFAULT_HOLD fragmented=%t delivery_ms=%.3f exit_items=%d", options.fragmentSlots, float64(time.Since(started))/float64(time.Millisecond), holdAfter.ReadyForExitPackets-holdBefore.ReadyForExitPackets)
			}
			deadline := time.Now().Add(time.Second)
			for !bseScheduleFinishedSuccessfully(before, pair[0].dev.BSEStats()) {
				if options.defaultHold && pair[0].dev.BSEStats().FailedSchedules > failedBefore {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("progressive episode did not finish: stats=%+v holding=%+v", pair[0].dev.BSEStats(), domain.HoldingStats())
				}
				time.Sleep(time.Millisecond)
			}
			if options.defaultHold {
				t.Logf("BSE_DEFAULT_HOLD_RESULT fragmented=%t failed=%d", options.fragmentSlots, pair[0].dev.BSEStats().FailedSchedules-failedBefore)
			}
		}
		peer.Stop()
		if options.stream {
			other := pair[1].dev.allowedips.Lookup(pair[0].ip.AsSlice())
			other.Stop()
			other.bseScheduler.Lock()
			active, stopping := other.bseScheduler.active, other.bseScheduler.stopping
			other.bseScheduler.Unlock()
			if active || !stopping {
				t.Fatal("reverse stream scheduler not joined")
			}
		}
		peer.bseScheduler.Lock()
		busy, stopped := peer.bseScheduler.active, peer.bseScheduler.stopping
		peer.bseScheduler.Unlock()
		if busy || !stopped {
			t.Fatal("Stop did not join scheduler")
		}
		state, err := domain.StateNow()
		if err != nil || state.ReservedHundredths != 0 {
			t.Fatal("Stop retained reservation", state, err)
		}
		return
	}
	if scheduled {
		peer := pair[0].dev.allowedips.Lookup(pair[1].ip.AsSlice())
		if peer == nil {
			t.Fatal("no selected peer")
		}
		peer.keypairs.RLock()
		key := peer.keypairs.current
		peer.endpoint.Lock()
		pathBound := peer.noisePathMatchesLocked(key)
		pathConfirmed := peer.autonomousBSEAllowedLocked(key)
		peer.endpoint.Unlock()
		peer.keypairs.RUnlock()
		if !pathBound {
			t.Fatal("confirmed key lacks matching Noise path witness")
		}
		if !pathConfirmed {
			t.Fatal("transport confirmation missing")
		}
		p := bse.ScheduleProfile{MaxHold: 8 * time.Millisecond, Active: bse.ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: 25 * time.Millisecond, MaxInterval: 25 * time.Millisecond, MinOuterBytes: 256, MaxOuterBytes: 256}}
		if held {
			p.Active.MinSlots = 2
			p.Active.MaxSlots = 2
			p.Active.MinInterval = 4 * time.Millisecond
			p.Active.MaxInterval = 4 * time.Millisecond
			if deadline {
				p.Active.MinInterval = 25 * time.Millisecond
				p.Active.MaxInterval = 25 * time.Millisecond
			}
		}
		proposal, err := bse.SampleEpisode(p, bse.Active, 100, 256)
		if err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, max(120, exitSize))
		packet[0], packet[12], packet[15], packet[16], packet[19] = 0x45, 1, 1, 1, 2
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		controller := peer.bseMode.Load()
		if controller == nil {
			t.Fatal("existing peer missed mode controller")
		}
		beforeMode, err := controller.StateNow()
		if err != nil {
			t.Fatal(err)
		}
		if exitSize > 0 {
			grant, path, admitErr := peer.admitBSEEpisode(key, proposal, 0, 512)
			if admitErr != nil {
				t.Fatal("exit reservation", admitErr)
			}
			defer grant.Cancel()
			err = peer.sendBSEExit(ctx, key, path, grant, [][]byte{packet})
			if err == nil {
				if duplicate := peer.sendBSEExit(ctx, key, path, grant, [][]byte{packet}); duplicate == nil {
					t.Fatal("exit replay accepted")
				}
			}
		} else if held {
			err = peer.runBSEHeldSlots(ctx, key, proposal, [][]byte{packet})
		} else if options.slotTrace != nil {
			err = options.slotTrace.run(ctx, peer, key, proposal, packet)
		} else {
			err = peer.runBSESlots(ctx, key, proposal, func(bse.Slot) ([][]byte, error) { return [][]byte{packet}, nil })
		}
		if err != nil {
			t.Fatal("scheduled useful send", err)
		}
		afterMode, err := controller.StateNow()
		if err != nil || afterMode.Revision <= beforeMode.Revision || afterMode.Mode != bse.Active || !afterMode.CanStart {
			t.Fatal("useful TX hook or confirmed path readiness", beforeMode, afterMode, err)
		}
		if held {
			stats := domain.HoldingStats()
			if stats.TransferredPackets != 1 || stats.DroppedPackets != 0 {
				t.Fatal("held transfer", stats)
			}
			if deadline && (stats.ReadyForExitPackets != 1 || stats.ExpiredBatches != 1) {
				t.Fatal("deadline exit not exercised", stats)
			}
		}
		select {
		case got := <-pair[1].tun.Inbound:
			if !bytes.Equal(got, packet) {
				t.Fatal("scheduled payload changed")
			}
		case <-ctx.Done():
			t.Fatal("scheduled payload absent")
		}
		if err := peer.runBSESlots(ctx, key, proposal, nil); err != nil {
			t.Fatal("scheduled dummy", err)
		}
		select {
		case <-pair[1].tun.Inbound:
			t.Fatal("dummy became user traffic")
		case <-time.After(25 * time.Millisecond):
		}
		for i := range pair {
			if stats := pair[i].dev.BSEStats(); stats.BudgetRejectedUsefulDatagrams != 0 {
				t.Fatal("useful budget rejection", i, stats)
			}
		}
	}
}

func TestBSEConfiguredDeviceInvalid(t *testing.T) {
	cfg, _ := genConfigs(t, "s1", "16", "s2", "16", "s3", "16", "s4", "25", "header_protection_key", strings.Repeat("11", 32))
	domain, _ := bse.NewSendDomain(1_000_000, time.Now())
	local, _ := bse.ParseCapabilities([]byte{1, 0, 0, 0})
	good := BSEConfig{LocalRX: local, OuterMTU: 1500, Domain: domain}
	for _, what := range []string{"no HP", "no domain", "bad MTU", "bad caps", "bad UAPI", "uncontrolled schedule", "missing mode", "idle schedule", "bad schedule"} {
		profile := good
		uapi := cfg[0]
		switch what {
		case "no HP":
			uapi = ""
		case "no domain":
			profile.Domain = nil
		case "bad MTU":
			profile.OuterMTU = 60
		case "bad caps":
			profile.LocalRX = bse.Capabilities{}
		case "bad UAPI":
			uapi = "invalid_property=1\n\n"
		case "uncontrolled schedule", "missing mode", "idle schedule", "bad schedule":
			mode := bse.ModeProfile{MinSlots: 1, MaxSlots: 1, MinInterval: time.Millisecond, MaxInterval: time.Millisecond, MinOuterBytes: 256, MaxOuterBytes: 256}
			profile.Schedule = bse.ScheduleProfile{Active: mode, Bulk: mode}
			profile.ControlledScheduler = what != "uncontrolled schedule"
			if what != "missing mode" {
				profile.ModePolicy = bse.ModePolicy{ActivityWindow: time.Second, BulkQueueBytes: 1024}
			}
			if what == "idle schedule" {
				profile.Schedule.Idle = mode
				profile.Schedule.IdleBytesPerSecond = 1
			}
			if what == "bad schedule" {
				profile.Schedule.Active.MaxSlots = 0
			}
		}
		tun := tuntest.NewChannelTUN()
		device, err := NewDeviceConfigured(tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "BSE-reject"), uapi, &profile)
		if err == nil || device != nil {
			if device != nil {
				device.Close()
			}
			t.Fatal("invalid startup accepted", what)
		}
	}
}
