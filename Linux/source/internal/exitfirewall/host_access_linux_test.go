// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package exitfirewall

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

func TestHostAccessProbe(t *testing.T) {
	if os.Getenv("IRVIO_HOST_PROBE") != "1" {
		t.Skip("subprocess helper")
	}
	d := net.Dialer{Timeout: 300 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(os.Getenv("IRVIO_HOST_SOURCE"))}}
	c, err := d.Dial("tcp", os.Getenv("IRVIO_HOST_TARGET"))
	if os.Getenv("IRVIO_HOST_STREAM") == "1" {
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil || b[0] != 7 {
			t.Fatalf("initial stream: %v", err)
		}
		fmt.Println("READY")
		if _, err := io.ReadFull(os.Stdin, b); err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		_, _ = c.Write([]byte{8})
		if _, err := io.ReadFull(c, b); err == nil {
			t.Fatal("revoked established stream still delivered")
		}
		return
	}
	if c != nil {
		c.Close()
	}
	if (err == nil) != (os.Getenv("IRVIO_HOST_EXPECT") == "allow") {
		t.Fatalf("unexpected connect result: %v", err)
	}
}

func TestPrivilegedIndividualHostAccessTraffic(t *testing.T) {
	if os.Getenv("HYDRA_EXITFIREWALL_PRIVILEGED") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated privileged namespace required")
	}
	ctx := context.Background()
	name := fmt.Sprintf("irvio-ha-%d", os.Getpid())
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("netns", "add", name)
	defer exec.Command("ip", "netns", "delete", name).Run()
	ip("link", "add", "hydra0", "type", "veth", "peer", "name", "ha-peer")
	defer exec.Command("ip", "link", "delete", "hydra0").Run()
	ip("link", "set", "ha-peer", "netns", name)
	ip("addr", "add", "10.77.0.1/24", "dev", "hydra0")
	ip("link", "set", "hydra0", "up")
	ip("-n", name, "addr", "add", "10.77.0.2/24", "dev", "ha-peer")
	ip("-n", name, "addr", "add", "10.77.0.3/24", "dev", "ha-peer")
	ip("-n", name, "link", "set", "ha-peer", "up")
	for _, port := range []int{22, 3389, 5900, 5901, 445} {
		l, err := net.Listen("tcp", fmt.Sprintf("10.77.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}()
	}
	owner, err := (NFTBackend{}).Apply(ctx, testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	i := owner.(*nftInstallation)
	before := forwardRuleLabels(t)
	probe := func(source string, port int, allow bool) {
		t.Helper()
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ip", "netns", "exec", name, binary, "-test.run=^TestHostAccessProbe$")
		expect := "deny"
		if allow {
			expect = "allow"
		}
		cmd.Env = append(os.Environ(), "IRVIO_HOST_PROBE=1", "IRVIO_HOST_SOURCE="+source, fmt.Sprintf("IRVIO_HOST_TARGET=10.77.0.1:%d", port), "IRVIO_HOST_EXPECT="+expect)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("source=%s port=%d allow=%v: %v %s", source, port, allow, err, out)
		}
	}
	probe("10.77.0.2", 22, false)
	if err := i.SetHostAccess(ctx, netip.MustParseAddr("10.77.0.1"), []netip.Addr{netip.MustParseAddr("10.77.0.2")}); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{22, 3389, 5900} {
		probe("10.77.0.2", port, true)
		probe("10.77.0.3", port, false)
	}
	probe("10.77.0.2", 5901, false)
	probe("10.77.0.2", 445, false)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stream := exec.Command("ip", "netns", "exec", name, binary, "-test.run=^TestHostAccessProbe$")
	stream.Env = append(os.Environ(), "IRVIO_HOST_PROBE=1", "IRVIO_HOST_SOURCE=10.77.0.2", "IRVIO_HOST_TARGET=10.77.0.1:22", "IRVIO_HOST_STREAM=1")
	input, err := stream.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := stream.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if stream.ProcessState == nil {
			stream.Process.Kill()
			stream.Wait()
		}
	}()
	scanner := bufio.NewScanner(output)
	if !scanner.Scan() || scanner.Text() != "READY" {
		t.Fatal("stream probe not ready")
	}
	if err := i.SetHostAccess(ctx, netip.MustParseAddr("10.77.0.1"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	for scanner.Scan() {
		t.Log(scanner.Text())
	}
	if err := stream.Wait(); err != nil {
		t.Fatal("established stream revocation", err)
	}
	probe("10.77.0.2", 22, false)
	if !slices.Equal(before, forwardRuleLabels(t)) {
		t.Fatal("host permission changed Internet/LAN forwarding policy")
	}
}
