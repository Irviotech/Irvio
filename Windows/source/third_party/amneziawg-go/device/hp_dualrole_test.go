// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package device

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/bse"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestBSEDualRoleHPDeviceUDP(t *testing.T) {
	for _, equal := range []bool{false, true} {
		t.Run(fmt.Sprint(equal), func(t *testing.T) {
			var private [3]NoisePrivateKey
			var public [3]NoisePublicKey
			var nodes [3]testPeer
			for i := range private {
				if _, err := rand.Read(private[i][:]); err != nil {
					t.Fatal(err)
				}
				public[i] = private[i].publicKey()
			}
			edges := [][2]int{{0, 1}, {1, 0}, {0, 2}, {2, 0}}
			for i := range nodes {
				hp := strings.Repeat("11", 32)
				if i == 1 && !equal {
					hp = strings.Repeat("22", 32)
				}
				cfg := uapiCfg("private_key", hex.EncodeToString(private[i][:]), "listen_port", "0", "s1", "16", "s2", "16", "s3", "16", "s4", "25", "header_protection_key", hp)
				for _, edge := range edges {
					if edge[0] == i && edge != ([2]int{0, 1}) {
						cfg += uapiCfg("public_key", hex.EncodeToString(public[edge[1]][:]), "allowed_ip", fmt.Sprintf("1.0.0.%d/32", edge[1]+1))
					}
				}
				domain, err := bse.NewSendDomain(10_000_000, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				caps, _ := bse.ParseCapabilities([]byte{1, 0, 0, 0})
				nodes[i].tun = tuntest.NewChannelTUN()
				<-nodes[i].tun.TUN().Events()
				nodes[i].dev, err = NewDeviceConfigured(nodes[i].tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "dual-HP"), cfg, &BSEConfig{LocalRX: caps, OuterMTU: 256, Domain: domain})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(nodes[i].dev.Close)
			}
			var upstream HeaderCipherKey
			for i := range upstream {
				upstream[i] = 0x22
				if equal {
					upstream[i] = 0x11
				}
			}
			for i := range nodes {
				if err := nodes[i].dev.Up(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := nodes[0].dev.NewPeerWithUpstreamHP(public[1], upstream); err != nil {
				t.Fatal(err)
			}
			for _, edge := range edges {
				if err := nodes[edge[0]].dev.IpcSet(uapiCfg("public_key", hex.EncodeToString(public[edge[1]][:]), "allowed_ip", fmt.Sprintf("1.0.0.%d/32", edge[1]+1), "endpoint", fmt.Sprintf("127.0.0.1:%d", nodes[edge[1]].dev.net.port))); err != nil {
					t.Fatal(err)
				}
			}
			for _, i := range []int{1, 2} {
				if err := nodes[i].dev.LookupPeer(public[0]).SendHandshakeInitiation(false); err != nil {
					t.Fatal(err)
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for _, edge := range edges {
				peer := nodes[edge[0]].dev.LookupPeer(public[edge[1]])
				for peer.keypairs.Current() == nil {
					if time.Now().After(deadline) {
						t.Fatal("dual-role handshake timeout")
					}
					time.Sleep(time.Millisecond)
				}
			}
			exchange := func(edges [][2]int) {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				var expected [3]map[string]bool
				for i := range expected {
					expected[i] = make(map[string]bool)
				}
				packets := make([][]byte, len(edges))
				for i, edge := range edges {
					p := make([]byte, 120)
					p[0], p[12], p[15], p[16], p[19] = 0x45, 1, byte(edge[0]+1), 1, byte(edge[1]+1)
					binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
					p[20] = byte(i)
					packets[i] = p
					expected[edge[1]][string(p)] = true
				}
				results := make(chan error, len(edges)+len(nodes))
				for i := range nodes {
					go func(i int) {
						for len(expected[i]) > 0 {
							select {
							case p := <-nodes[i].tun.Inbound:
								if !expected[i][string(p)] {
									results <- fmt.Errorf("unexpected payload at node %d", i)
									return
								}
								delete(expected[i], string(p))
							case <-ctx.Done():
								results <- ctx.Err()
								return
							}
						}
						results <- nil
					}(i)
				}
				for i, edge := range edges {
					go func(i, source int) {
						select {
						case nodes[source].tun.Outbound <- bytes.Clone(packets[i]):
							results <- nil
						case <-ctx.Done():
							results <- ctx.Err()
						}
					}(i, edge[0])
				}
				for range len(edges) + len(nodes) {
					if err := <-results; err != nil {
						t.Fatal(err)
					}
				}
			}
			exchange(edges)
			nodes[0].dev.RemovePeer(public[1])
			exchange([][2]int{{0, 2}, {2, 0}})
		})
	}
}
