// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package productruntime

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsListenPreparationReplacesExcludedPersistedPort(t *testing.T) {
	p := testWindowsProfile(t)
	testWindowsRecord(t, p.Path(), ListenPortFilename, `{"version":1,"tcp_port":49926}`)
	port, changed, err := prepareWindowsListenPort(p.Path(), func() (int, error) { return 44003, nil }, func(p int) error {
		if p == 49926 {
			return windows.WSAEACCES
		}
		return nil
	})
	if err != nil || !changed || port != 44003 {
		t.Fatalf("port=%d changed=%v err=%v", port, changed, err)
	}
	got, err := ResolveListenPort(p.Path())
	if err != nil || got != port {
		t.Fatalf("persistence: %d %v", got, err)
	}
	_, changed, err = prepareWindowsListenPort(p.Path(), func() (int, error) { t.Fatal("usable port regenerated"); return 0, nil }, func(int) error { return nil })
	if err != nil || changed {
		t.Fatalf("stable port changed: %v %v", changed, err)
	}
}

func TestWindowsListenPreparationFailurePreservesRecord(t *testing.T) {
	p := testWindowsProfile(t)
	testWindowsRecord(t, p.Path(), ListenPortFilename, `{"version":1,"tcp_port":49926}`)
	path := filepath.Join(p.Path(), ListenPortFilename)
	before, _ := os.ReadFile(path)
	_, _, err := prepareWindowsListenPort(p.Path(), func() (int, error) { return 44003, nil }, func(int) error { return windows.WSAEACCES })
	if err == nil {
		t.Fatal("exhaustion accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed selection changed persisted port")
	}
}

func TestWindowsListenPreparationNativeExcludedRegression(t *testing.T) {
	if err := probeWindowsListenPort(49926); !errors.Is(err, windows.WSAEACCES) {
		t.Skip("lab port 49926 is not currently excluded")
	}
	p := testWindowsProfile(t)
	testWindowsRecord(t, p.Path(), ListenPortFilename, `{"version":1,"tcp_port":49926}`)
	port, changed, err := PrepareListenPortForStart(p.Path())
	if err != nil || !changed || port == 49926 {
		t.Fatalf("port=%d changed=%v err=%v", port, changed, err)
	}
	if err := probeWindowsListenPort(port); err != nil {
		t.Fatal("replacement is not bindable:", err)
	}
	t.Logf("excluded port 49926 replaced by bindable port %d", port)
}

func TestWindowsListenSelectionSkipsExcludedAndOccupied(t *testing.T) {
	count := 0
	port, err := selectWindowsListenPort(func() (int, error) { count++; return 44000 + count, nil }, func(port int) error {
		switch port {
		case 44001:
			return fmt.Errorf("bind: %w", windows.WSAEACCES)
		case 44002:
			return windows.WSAEADDRINUSE
		default:
			return nil
		}
	})
	if err != nil || port != 44003 || count != 3 {
		t.Fatalf("port=%d attempts=%d err=%v", port, count, err)
	}
}

func TestWindowsListenSelectionBoundedAndUnexpectedError(t *testing.T) {
	count := 0
	_, err := selectWindowsListenPort(func() (int, error) { count++; return 44000, nil }, func(int) error { return windows.WSAEACCES })
	if err == nil || count != 32 {
		t.Fatalf("attempts=%d err=%v", count, err)
	}
	want := errors.New("unexpected socket failure")
	count = 0
	_, err = selectWindowsListenPort(func() (int, error) { count++; return 44000, nil }, func(int) error { return want })
	if !errors.Is(err, want) || count != 1 {
		t.Fatalf("attempts=%d err=%v", count, err)
	}
}

func TestWindowsListenSelectionPersistedPortNotReprobed(t *testing.T) {
	p := testWindowsProfile(t)
	testWindowsRecord(t, p.Path(), ListenPortFilename, `{"version":1,"tcp_port":49926}`)
	port, err := ResolveListenPort(p.Path())
	if err != nil || port != 49926 {
		t.Fatalf("persisted port changed: %d %v", port, err)
	}
}
