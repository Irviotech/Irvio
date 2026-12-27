// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"slices"
	"sync"
)

const (
	ActiveFilename     = "split-active-v1.json"
	ActiveLockFilename = ".split-active-v1.lock"
	MaxDestinations    = 4096
	maxActiveBytes     = 256 * 1024
)

// ActiveState belongs to a single Connect intent, not to editable preferences.
type ActiveState struct {
	ID        string
	Policy    Policy
	Addresses []netip.Addr
}

type activeRecord struct {
	Version   int             `json:"version"`
	ID        string          `json:"id"`
	Policy    json.RawMessage `json:"policy"`
	Addresses []netip.Addr    `json:"addresses"`
}

type ActiveJournal struct {
	mu             sync.Mutex
	storage        policyStorage
	state          ActiveState
	closed, failed bool
}

// OpenActive uses an owner-protected runtime directory and never silently resets corrupt state.
func OpenActive(directory string) (*ActiveJournal, error) {
	storage, err := openNamedStorage(directory, ActiveFilename, ActiveLockFilename, maxActiveBytes)
	if err != nil {
		return nil, err
	}
	data, err := storage.read()
	var state ActiveState
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	} else if err == nil {
		state, err = decodeActive(data)
	}
	if err != nil {
		return nil, errors.Join(err, storage.close())
	}
	return &ActiveJournal{storage: storage, state: state}, nil
}

func (j *ActiveJournal) Snapshot() (ActiveState, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.failed {
		return ActiveState{}, ErrNotReady
	}
	state := j.state
	state.Addresses = slices.Clone(state.Addresses)
	return state, nil
}

// Begin persists the immutable policy before its ID is placed in Connect intent.
func (j *ActiveJournal) Begin(policy Policy) (ActiveState, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.failed {
		return ActiveState{}, ErrNotReady
	}
	if j.state.ID != "" {
		return ActiveState{}, ErrStale
	}
	if policy.Digest() == "" {
		return ActiveState{}, ErrInvalid
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ActiveState{}, err
	}
	state := ActiveState{ID: hex.EncodeToString(nonce[:]), Policy: policy}
	if err := j.write(state); err != nil {
		return ActiveState{}, err
	}
	return state, nil
}

// Persist guards before DNS delivery, rejecting stale sessions and any loss of previous guards.
func (j *ActiveJournal) Persist(ctx context.Context, id, digest string, addresses []netip.Addr) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.failed {
		return ErrNotReady
	}
	if id == "" || id != j.state.ID || digest != j.state.Policy.Digest() {
		return ErrStale
	}
	if !j.state.Policy.Enabled() {
		return ErrInvalid
	}
	if len(addresses) > MaxDestinations {
		return ErrCapacity
	}
	addresses = slices.Clone(addresses)
	slices.SortFunc(addresses, func(a, b netip.Addr) int { return a.Compare(b) })
	addresses = slices.Compact(addresses)
	for _, a := range addresses {
		if !PublicDestination(a) {
			return ErrInvalid
		}
	}
	for _, a := range j.state.Addresses {
		if _, ok := slices.BinarySearchFunc(addresses, a, func(a, b netip.Addr) int { return a.Compare(b) }); !ok {
			return ErrStale
		}
	}
	if slices.Equal(addresses, j.state.Addresses) {
		return ctx.Err()
	}
	state := j.state
	state.Addresses = addresses
	if err := j.write(state); err != nil {
		return err
	}
	return ctx.Err()
}

// Clear is called only after explicit teardown; stale cleanup cannot clear a newer session.
func (j *ActiveJournal) Clear(id string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.failed {
		return ErrNotReady
	}
	if id == "" || id != j.state.ID {
		return ErrStale
	}
	return j.write(ActiveState{})
}

func (j *ActiveJournal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	return j.storage.close()
}

func (j *ActiveJournal) write(state ActiveState) error {
	policy := json.RawMessage(`null`)
	if state.ID != "" {
		var err error
		policy, err = encodePolicy(state.Policy)
		if err != nil {
			return err
		}
	}
	addresses := slices.Clone(state.Addresses)
	if addresses == nil {
		addresses = []netip.Addr{}
	}
	data, err := json.Marshal(activeRecord{1, state.ID, policy, addresses})
	if err != nil {
		return err
	}
	if len(data) > maxActiveBytes {
		return ErrCapacity
	}
	if err := j.storage.write(data); err != nil {
		j.failed = true
		return err
	}
	j.state = state
	return nil
}

func decodeActive(data []byte) (ActiveState, error) {
	if len(data) > maxActiveBytes {
		return ActiveState{}, ErrCapacity
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return ActiveState{}, ErrInvalid
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return ActiveState{}, ErrInvalid
		}
		switch key {
		case "version", "id", "policy", "addresses":
		default:
			return ActiveState{}, ErrInvalid
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return ActiveState{}, ErrInvalid
		}
		fields[key] = raw
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || len(fields) != 4 {
		return ActiveState{}, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ActiveState{}, ErrInvalid
	}
	for _, key := range []string{"version", "id", "addresses"} {
		if bytes.Equal(fields[key], []byte("null")) {
			return ActiveState{}, ErrInvalid
		}
	}
	var record activeRecord
	if json.Unmarshal(data, &record) != nil || record.Version != 1 {
		return ActiveState{}, ErrInvalid
	}
	if record.ID == "" {
		if !bytes.Equal(record.Policy, []byte("null")) || len(record.Addresses) != 0 {
			return ActiveState{}, ErrInvalid
		}
		return ActiveState{}, nil
	}
	id, err := hex.DecodeString(record.ID)
	if err != nil || len(id) != 16 || hex.EncodeToString(id) != record.ID {
		return ActiveState{}, ErrInvalid
	}
	policy, err := decodePolicy(record.Policy)
	if err != nil {
		return ActiveState{}, err
	}
	if len(record.Addresses) > MaxDestinations || !policy.Enabled() && len(record.Addresses) != 0 {
		return ActiveState{}, ErrInvalid
	}
	for i, a := range record.Addresses {
		if !PublicDestination(a) || i > 0 && record.Addresses[i-1].Compare(a) >= 0 {
			return ActiveState{}, ErrInvalid
		}
	}
	return ActiveState{ID: record.ID, Policy: policy, Addresses: record.Addresses}, nil
}
