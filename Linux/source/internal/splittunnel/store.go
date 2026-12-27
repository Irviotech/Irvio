// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
)

const (
	Filename       = "split-tunnel-v1.json"
	LockFilename   = ".split-tunnel-v1.lock"
	maxStoredBytes = MaxPolicyBytes + 1024
)

type policyStorage interface {
	read() ([]byte, error)
	write([]byte) error
	close() error
}

type Store struct {
	mu      sync.Mutex
	storage policyStorage
	policy  Policy
	closed  bool
	failed  bool
}

func Open(directory string) (*Store, error) {
	storage, err := openStorage(directory)
	if err != nil {
		return nil, err
	}
	data, err := storage.read()
	var policy Policy
	if errors.Is(err, os.ErrNotExist) {
		policy, err = NewPolicy(false, nil)
	} else if err == nil {
		policy, err = decodePolicy(data)
	}
	if err != nil {
		return nil, errors.Join(err, storage.close())
	}
	return &Store{storage: storage, policy: policy}, nil
}

func (s *Store) Snapshot() (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.failed {
		return Policy{}, ErrNotReady
	}
	return s.policy, nil
}

func (s *Store) Set(enabled bool, domains []string) (Policy, error) {
	policy, err := NewPolicy(enabled, domains)
	if err != nil {
		return Policy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.failed {
		return Policy{}, ErrNotReady
	}
	data, err := encodePolicy(policy)
	if err != nil {
		return Policy{}, err
	}
	if len(data) > maxStoredBytes {
		return Policy{}, ErrCapacity
	}
	if err := s.storage.write(data); err != nil {
		s.failed = true
		return Policy{}, err
	}
	s.policy = policy
	return policy, nil
}

func encodePolicy(policy Policy) ([]byte, error) {
	if policy.Digest() == "" {
		return nil, ErrInvalid
	}
	domains := policy.Domains()
	if domains == nil {
		domains = []string{}
	}
	return json.Marshal(struct {
		Version int      `json:"version"`
		Enabled bool     `json:"enabled"`
		Domains []string `json:"domains"`
	}{1, policy.Enabled(), domains})
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.storage.close()
}

func decodePolicy(data []byte) (Policy, error) {
	if len(data) > maxStoredBytes {
		return Policy{}, ErrCapacity
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return Policy{}, ErrInvalid
	}
	seen := map[string]bool{}
	var version int
	var enabled bool
	var domains []string
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return Policy{}, ErrInvalid
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return Policy{}, ErrInvalid
		}
		seen[key] = true
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil || bytes.Equal(raw, []byte("null")) {
			return Policy{}, ErrInvalid
		}
		switch key {
		case "version":
			err = json.Unmarshal(raw, &version)
		case "enabled":
			err = json.Unmarshal(raw, &enabled)
		case "domains":
			err = json.Unmarshal(raw, &domains)
		default:
			return Policy{}, ErrInvalid
		}
		if err != nil {
			return Policy{}, ErrInvalid
		}
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') || len(seen) != 3 || version != 1 {
		return Policy{}, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return Policy{}, ErrInvalid
	}
	return NewPolicy(enabled, domains)
}
