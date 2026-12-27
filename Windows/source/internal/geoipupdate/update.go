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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

const maxDatabase = 64 << 20

const week = 7 * 24 * time.Hour

// Schedule runs only while the desktop daemon is alive; the marker survives restarts.
func (u *Updater) Schedule(ctx context.Context, path string) {
	for ctx.Err() == nil {
		delay := nextCheck(path, time.Now())
		if delay == 0 {
			marker := path + ".weekly"
			if os.MkdirAll(filepath.Dir(path), 0755) == nil && os.WriteFile(marker, []byte("1\n"), 0600) == nil {
				u.Start(ctx, path)
				delay = week
			} else {
				delay = time.Hour
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func nextCheck(path string, now time.Time) time.Duration {
	var latest time.Time
	for _, name := range []string{path, path + ".weekly"} {
		if info, err := os.Stat(name); err == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
	}
	return min(week, max(0, latest.Add(week).Sub(now)))
}

type State struct {
	Running   bool
	Completed bool
	Error     string
}
type Updater struct {
	mu    sync.Mutex
	state State
}

func (u *Updater) State() State { u.mu.Lock(); defer u.mu.Unlock(); return u.state }

func (u *Updater) Start(parent context.Context, path string) State {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state.Running {
		return u.state
	}
	u.state = State{Running: true}
	go func() {
		ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
		defer cancel()
		client := &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return fmt.Errorf("GeoIP download redirects are not allowed")
		}}
		url := "https://download.db-ip.com/free/dbip-country-lite-" + time.Now().UTC().Format("2006-01") + ".mmdb.gz"
		err := update(ctx, client, url, path)
		u.mu.Lock()
		defer u.mu.Unlock()
		u.state = State{Completed: err == nil}
		if err != nil {
			u.state.Error = err.Error()
		}
	}()
	return u.state
}

func update(ctx context.Context, client *http.Client, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GeoIP download failed; check Internet access")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("DB-IP download returned HTTP %d; try again later", response.StatusCode)
	}
	compressed := io.LimitReader(response.Body, maxDatabase+1)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return fmt.Errorf("DB-IP response is not a valid gzip database")
	}
	defer gz.Close()
	data, err := io.ReadAll(io.LimitReader(gz, maxDatabase+1))
	if err != nil || len(data) > maxDatabase {
		return fmt.Errorf("GeoIP database is incomplete or too large")
	}
	reader, err := maxminddb.OpenBytes(data)
	if err != nil {
		return fmt.Errorf("Invalid GeoIP MMDB")
	}
	defer reader.Close()
	if !strings.Contains(strings.ToLower(reader.Metadata.DatabaseType), "dbip-country") {
		return fmt.Errorf("Unexpected GeoIP database type")
	}
	if err := reader.Verify(); err != nil {
		return fmt.Errorf("GeoIP integrity validation failed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("Cannot create GeoIP directory: %w", err)
	}
	next, err := stage(path, data)
	if err != nil {
		return err
	}
	defer os.Remove(next)
	old, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("Cannot back up GeoIP database: %w", err)
	}
	if err == nil {
		if bytes.Equal(old, data) {
			return nil
		}
		backup, err := stage(path, old)
		if err != nil {
			return err
		}
		defer os.Remove(backup)
		if err := os.Rename(backup, path+".bak"); err != nil {
			return fmt.Errorf("Cannot replace GeoIP backup: %w", err)
		}
	}
	if err := os.Rename(next, path); err != nil {
		return fmt.Errorf("Cannot install GeoIP database: %w", err)
	}
	return nil
}

func stage(path string, data []byte) (name string, err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".geoip-*")
	if err != nil {
		return "", err
	}
	name = f.Name()
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(name)
		}
	}()
	if err = f.Chmod(0644); err != nil {
		return name, err
	}
	if _, err = f.Write(data); err != nil {
		return name, err
	}
	if err = f.Sync(); err != nil {
		return name, err
	}
	err = f.Close()
	return name, err
}
