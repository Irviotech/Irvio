// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

type nativeStorage struct {
	dir, lock int
	filename  string
	limit     int
}

func openStorage(path string) (_ policyStorage, resultErr error) {
	return openNamedStorage(path, Filename, LockFilename, maxStoredBytes)
}

func openNamedStorage(path, filename, lockname string, limit int) (_ policyStorage, resultErr error) {
	dir, err := unix.Open(path, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	s := &nativeStorage{dir: dir, lock: -1, filename: filename, limit: limit}
	defer func() {
		if resultErr != nil {
			s.close()
		}
	}()
	var st unix.Stat_t
	if err := unix.Fstat(dir, &st); err != nil {
		return nil, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0o022 != 0 {
		return nil, ErrInvalid
	}
	s.lock, err = unix.Openat(dir, lockname, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	if err := privateFile(s.lock); err != nil {
		return nil, err
	}
	if err := unix.Flock(s.lock, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	return s, nil
}

func privateFile(fd int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o777 != 0o600 || st.Nlink != 1 {
		return ErrInvalid
	}
	return nil
}

func (s *nativeStorage) read() ([]byte, error) {
	fd, err := unix.Openat(s.dir, s.filename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), s.filename)
	defer f.Close()
	if err := privateFile(fd); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, int64(s.limit)+1))
}

func (s *nativeStorage) write(data []byte) error {
	if len(data) > s.limit {
		return ErrCapacity
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	name := ".split-tunnel-v1-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(s.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(s.dir, name, 0)
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(s.dir, name, s.dir, s.filename); err != nil {
		return err
	}
	return unix.Fsync(s.dir)
}

func (s *nativeStorage) close() error {
	var err error
	if s.lock >= 0 {
		err = unix.Close(s.lock)
	}
	return errors.Join(err, unix.Close(s.dir))
}
