// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

// Package bseprofile protects profile delivery inside authenticated end-peer transcripts.
package bseprofile

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const MaxPlaintext = 4096
const envelopeDomain = "irvio/bse-profile-envelope/v1\x00"

var ErrEnvelope = errors.New("invalid BSE profile envelope")

// Attempt owns an ephemeral client key; transcript authentication is the caller's responsibility.
type Attempt struct{ key *ecdh.PrivateKey }

func (*Attempt) String() string               { return "BSE profile attempt [redacted]" }
func (*Attempt) GoString() string             { return "BSE profile attempt [redacted]" }
func (*Attempt) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

func NewAttempt() (*Attempt, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Attempt{key: key}, nil
}

func (a *Attempt) PublicKey() []byte {
	if a == nil || a.key == nil {
		return nil
	}
	return a.key.PublicKey().Bytes()
}

// Seal binds ciphertext to a verified context digest and both ephemeral public keys.
func Seal(clientPublic []byte, binding [32]byte, plaintext []byte) ([]byte, error) {
	if binding == ([32]byte{}) || len(plaintext) == 0 || len(plaintext) > MaxPlaintext {
		return nil, ErrEnvelope
	}
	client, err := ecdh.X25519().NewPublicKey(clientPublic)
	if err != nil {
		return nil, ErrEnvelope
	}
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := server.ECDH(client)
	if err != nil {
		return nil, ErrEnvelope
	}
	defer clear(shared)
	serverPublic := server.PublicKey().Bytes()
	key, aad, err := derive(shared, binding, clientPublic, serverPublic)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, ErrEnvelope
	}
	wire := make([]byte, 32+chacha20poly1305.NonceSize)
	copy(wire, serverPublic)
	if _, err := io.ReadFull(rand.Reader, wire[32:]); err != nil {
		return nil, err
	}
	return aead.Seal(wire, wire[32:], plaintext, aad), nil
}

// Open must only receive an envelope from a verified, correctly chained signed answer.
func (a *Attempt) Open(binding [32]byte, wire []byte) ([]byte, error) {
	const header = 32 + chacha20poly1305.NonceSize
	if a == nil || a.key == nil || binding == ([32]byte{}) || len(wire) < header+chacha20poly1305.Overhead+1 || len(wire) > header+chacha20poly1305.Overhead+MaxPlaintext {
		return nil, ErrEnvelope
	}
	server, err := ecdh.X25519().NewPublicKey(wire[:32])
	if err != nil {
		return nil, ErrEnvelope
	}
	shared, err := a.key.ECDH(server)
	if err != nil {
		return nil, ErrEnvelope
	}
	defer clear(shared)
	key, aad, err := derive(shared, binding, a.PublicKey(), wire[:32])
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, ErrEnvelope
	}
	plain, err := aead.Open(nil, wire[32:header], wire[header:], aad)
	if err != nil {
		return nil, ErrEnvelope
	}
	return plain, nil
}

func derive(shared []byte, binding [32]byte, client, server []byte) ([]byte, []byte, error) {
	aad := append([]byte(envelopeDomain), binding[:]...)
	aad = append(aad, client...)
	aad = append(aad, server...)
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, binding[:], aad), key); err != nil {
		clear(key)
		return nil, nil, ErrEnvelope
	}
	return key, aad, nil
}
