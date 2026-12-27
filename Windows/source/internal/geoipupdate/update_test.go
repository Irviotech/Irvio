// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package geoipupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func database(t *testing.T, epoch int64) []byte {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{BuildEpoch: 1700000000 + epoch, DatabaseType: "dbip-country-lite", IPVersion: 6, RecordSize: 24, Description: map[string]string{"en": "GeoIP test"}})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	_, network, _ := net.ParseCIDR("8.8.8.0/24")
	if err := tree.Insert(network, mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String("US")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestWeeklyCheckSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	now := time.Unix(1700000000, 0)
	if nextCheck(path, now) != 0 {
		t.Fatal("missing database must be due")
	}
	for _, file := range []string{path, path + ".weekly"} {
		if err := os.WriteFile(file, []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, now, now); err != nil {
			t.Fatal(err)
		}
		if nextCheck(path, now.Add(time.Hour)) != week-time.Hour {
			t.Fatal("incorrect persisted delay")
		}
		if nextCheck(path, now.Add(week)) != 0 {
			t.Fatal("weekly update not due")
		}
		now = now.Add(week)
	}
}

func TestUpdateRotationAndInvalidDownload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	first, second, third := database(t, 100), database(t, 200), database(t, 300)
	if err := os.WriteFile(path, first, 0644); err != nil {
		t.Fatal(err)
	}
	payload := second
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		z := gzip.NewWriter(w)
		_, _ = z.Write(payload)
		_ = z.Close()
	}))
	defer server.Close()
	check := func(name string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected %s: %v", name, err)
		}
	}
	if err := update(context.Background(), server.Client(), server.URL, path); err != nil {
		t.Fatal(err)
	}
	check(path, second)
	check(path+".bak", first)
	payload = third
	if err := update(context.Background(), server.Client(), server.URL, path); err != nil {
		t.Fatal(err)
	}
	check(path, third)
	check(path+".bak", second)
	payload = []byte("broken mmdb")
	if err := update(context.Background(), server.Client(), server.URL, path); err == nil {
		t.Fatal("invalid DB accepted")
	}
	check(path, third)
	check(path+".bak", second)
	status = http.StatusNotFound
	if err := update(context.Background(), server.Client(), server.URL, path); err == nil {
		t.Fatal("404 accepted")
	}
	check(path, third)
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 2 {
		t.Fatalf("temporary files leaked: %v %v", files, err)
	}
}

func TestLiveDBIPUpdate(t *testing.T) {
	if os.Getenv("IRVIO_TEST_LIVE_GEOIP") != "1" {
		t.Skip("explicit live download only")
	}
	path := filepath.Join(t.TempDir(), "country.mmdb")
	var u Updater
	for i := 0; i < 2; i++ {
		u.Start(context.Background(), path)
		deadline := time.Now().Add(4 * time.Minute)
		for u.State().Running && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
		}
		if state := u.State(); !state.Completed || state.Error != "" {
			t.Fatalf("live update: %+v", state)
		}
	}
	for _, name := range []string{path, path + ".bak"} {
		info, err := os.Stat(name)
		if err != nil || info.Size() == 0 {
			t.Fatalf("missing database: %v", err)
		}
		t.Logf("database bytes: %d", info.Size())
	}
}
