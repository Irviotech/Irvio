// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package productruntime

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Irviodotnet/Irvio/internal/winfile"
	"net"
	"strconv"

	"golang.org/x/sys/windows"
)

// PrepareListenPortForStart requires exclusive profile ownership and all previous runtimes stopped.
func PrepareListenPortForStart(dataDir string) (int, bool, error) {
	return prepareWindowsListenPort(dataDir, randomWindowsListenPort, probeWindowsListenPort)
}

func prepareWindowsListenPort(dataDir string, next func() (int, error), probe func(int) error) (int, bool, error) {
	port, err := ResolveListenPort(dataDir)
	if err != nil {
		return 0, false, err
	}
	if err = probe(port); err == nil {
		return port, false, nil
	}
	if !errors.Is(err, windows.WSAEACCES) && !errors.Is(err, windows.WSAEADDRINUSE) {
		return 0, false, fmt.Errorf("probe persisted desktop TCP port: %w", err)
	}
	directory, err := winfile.OpenDirectory(dataDir, false)
	if err != nil {
		return 0, false, err
	}
	defer directory.Close()
	before, err := readWindowsRecord(directory, ListenPortFilename)
	if err != nil {
		return 0, false, err
	}
	var current listenPortRecord
	if json.Unmarshal(before, &current) != nil || current.Version != 1 || current.TCPPort != port {
		return 0, false, errors.New("listen port changed during startup preparation")
	}
	replacement, err := selectWindowsListenPort(next, probe)
	if err != nil {
		return 0, false, err
	}
	after, err := readWindowsRecord(directory, ListenPortFilename)
	if err != nil {
		return 0, false, err
	}
	if !bytes.Equal(before, after) {
		return 0, false, errors.New("listen port changed during startup preparation")
	}
	data, err := json.Marshal(listenPortRecord{Version: 1, TCPPort: replacement})
	if err != nil {
		return 0, false, err
	}
	if err = directory.WriteAtomic(ListenPortFilename, data, true); err != nil {
		return 0, false, err
	}
	return replacement, true, nil
}

func randomWindowsListenPort() (int, error) {
	var value [2]byte
	if _, err := rand.Read(value[:]); err != nil {
		return 0, err
	}
	return 40000 + int(binary.BigEndian.Uint16(value[:]))%20000, nil
}

// Probe only newly generated ports; a persisted port may belong to the active runtime.
func probeWindowsListenPort(port int) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	return listener.Close()
}

func selectWindowsListenPort(next func() (int, error), probe func(int) error) (int, error) {
	for attempt := 0; attempt < 32; attempt++ {
		port, err := next()
		if err != nil {
			return 0, err
		}
		if port < 40000 || port > 59999 {
			return 0, errors.New("generated listen port outside product range")
		}
		if err = probe(port); err == nil {
			return port, nil
		}
		if !errors.Is(err, windows.WSAEACCES) && !errors.Is(err, windows.WSAEADDRINUSE) {
			return 0, fmt.Errorf("probe desktop TCP port: %w", err)
		}
	}
	return 0, errors.New("no available desktop TCP listen port after 32 attempts")
}
