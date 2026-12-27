// IRVIO Project
// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var payloadSHA string // embedded by the release builder
type request struct{ IP, Login, Password, Fingerprint, Role, Bootstrap, Action, InstallID, Peer string }

func event(stage, value string) {
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"stage": stage, "value": value})
}
func main() {
	if err := run(); err != nil {
		event("error", err.Error())
		os.Exit(1)
	}
}
func run() error {
	var r request
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 64000)).Decode(&r); err != nil {
		return errors.New("Invalid deploy request")
	}
	if net.ParseIP(r.IP) == nil || !regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$").MatchString(r.Login) {
		return errors.New("Invalid IP or login")
	}
	probe := r.Fingerprint == ""
	if !probe && (r.Role != "server" && r.Role != "private" || !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(r.InstallID) || r.Action == "" && (len(r.Bootstrap) > 16384 || !regexp.MustCompile("^irvio-bootstrap:v1:[A-Za-z0-9_-]+={0,2}$").MatchString(r.Bootstrap))) {
		return errors.New("Invalid role or network bootstrap")
	}
	addr := net.JoinHostPort(r.IP, "22")
	raw, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return errors.New("SSH unreachable")
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(20 * time.Second))
	var fingerprint string
	cfg := &ssh.ClientConfig{User: r.Login, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		fingerprint = ssh.FingerprintSHA256(k)
		if probe || fingerprint != r.Fingerprint {
			return errors.New("Unverified host key")
		}
		return nil
	}}
	if !probe {
		cfg.Auth = []ssh.AuthMethod{ssh.Password(r.Password)}
	}
	conn, chs, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if probe && fingerprint != "" {
		event("fingerprint", fingerprint)
		return nil
	}
	if err != nil {
		return errors.New("SSH authentication failed or host key changed")
	}
	client := ssh.NewClient(conn, chs, reqs)
	defer client.Close()
	raw.SetDeadline(time.Now().Add(18 * time.Minute))
	execute := func(command string, input io.Reader, output io.Writer) error {
		s, e := client.NewSession()
		if e != nil {
			return e
		}
		defer s.Close()
		s.Stdin = input
		s.Stdout = output
		return s.Run(command)
	}
	prefix := ""
	if r.Login != "root" {
		prefix = "sudo -n "
	}
	event("progress", "Checking clean Ubuntu host")
	if r.Action != "" {
		cmd := "/opt/irvio/manage.sh " + r.Role + " " + r.InstallID + " "
		switch r.Action {
		case "delete":
		case "members", "invite", "revoke":
			if r.Role != "private" {
				return errors.New("Private servers only")
			}
		default:
			return errors.New("Unknown operation")
		}
		cmd += r.Action
		if r.Action == "revoke" {
			if !regexp.MustCompile("^[1-9A-HJ-NP-Za-km-z]{32,128}$").MatchString(r.Peer) {
				return errors.New("Invalid peer ID")
			}
			cmd += " " + r.Peer
		}
		var out strings.Builder
		if execute(prefix+cmd, nil, &out) != nil {
			return errors.New("Operation refused: verify installation identity, credentials and service state")
		}
		event("result", strings.TrimSpace(out.String()))
		return nil
	}
	if execute(prefix+"sh -c '. /etc/os-release && test \"$ID\" = ubuntu && { test \"$VERSION_ID\" = 24.04 || test \"$VERSION_ID\" = 26.04; } && test \"$(dpkg --print-architecture)\" = amd64 && test -c /dev/net/tun && test -d /run/systemd/system && test ! -e /opt/irvio && test ! -e /var/lib/irvio && test ! -e /etc/irvio'", nil, io.Discard) != nil {
		return errors.New("Requires clean Ubuntu 24.04/26.04 amd64, TUN, systemd and root or passwordless sudo")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	pkg, err := os.Open(filepath.Join(filepath.Dir(exe), "irvio-deploy.tar.gz"))
	if err != nil {
		return errors.New("Deploy package missing")
	}
	defer pkg.Close()
	h := sha256.New()
	if _, err = io.Copy(h, pkg); err != nil || len(payloadSHA) != 64 || hex.EncodeToString(h.Sum(nil)) != payloadSHA {
		return errors.New("Deploy package checksum mismatch")
	}
	if _, err = pkg.Seek(0, 0); err != nil {
		return err
	}
	var path strings.Builder
	if execute(prefix+"mktemp -d /var/tmp/irvio-deploy.XXXXXXXX", nil, &path) != nil {
		return errors.New("Cannot create staging directory")
	}
	dir := strings.TrimSpace(path.String())
	if !regexp.MustCompile("^/var/tmp/irvio-deploy[.]([a-zA-Z0-9]{8})$").MatchString(dir) {
		return errors.New("Invalid staging directory")
	}
	defer execute(prefix+"rm -rf -- "+dir, nil, io.Discard)
	event("progress", "Transferring verified Linux package")
	if execute(prefix+"sh -c 'umask 077; cat > "+dir+"/payload.tgz'", pkg, io.Discard) != nil {
		return errors.New("Upload interrupted")
	}
	command := "set -eu; cd " + dir + "; echo " + payloadSHA + "  payload.tgz | sha256sum -c --status; tar xzf payload.tgz; export DEBIAN_FRONTEND=noninteractive; "
	if r.Role == "server" {
		command += "bash install.sh --role server --bootstrap " + r.Bootstrap + " > /var/log/irvio-deploy-install.log 2>&1"
	} else {
		command += "bash private-install.sh " + r.Bootstrap + " > /var/log/irvio-deploy-install.log 2>&1; cat invite/irvio-invitation-*.txt"
	}
	event("progress", "Installing and checking readiness")
	command += "; install -m0700 manage.sh /opt/irvio/manage.sh; printf %s " + r.Role + ":" + r.InstallID + " > /opt/irvio/deploy-id"
	if r.Role == "private" {
		command += "; install -m0755 payload/bin/irvio-members /opt/irvio/bin/irvio-members; cp -a integration/systemd /opt/irvio/deploy-units"
	}
	var result strings.Builder
	err = execute(prefix+"sh -c '"+command+"'", nil, &result)
	if err != nil {
		return errors.New("Installation or readiness failed; inspect /var/log/irvio-deploy-install.log and systemd journal on server")
	}
	if r.Role == "private" {
		sc := bufio.NewScanner(strings.NewReader(result.String()))
		if !sc.Scan() || !strings.HasPrefix(sc.Text(), "irvio-") {
			return errors.New("Sharing started but invitation unavailable")
		}
		event("invite", sc.Text())
	} else {
		event("ready", "Global server ready")
	}
	return nil
}
