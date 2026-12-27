// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package splittunnel

import (
	"errors"
	"io"
	"os"

	"github.com/Irviodotnet/Irvio/internal/winfile"
)

type nativeStorage struct {
	dir      *winfile.Directory
	lock     *os.File
	filename string
	limit    int
}

func openStorage(path string) (_ policyStorage, resultErr error) {
	return openNamedStorage(path, Filename, LockFilename, maxStoredBytes)
}

func openNamedStorage(path, filename, lockname string, limit int) (_ policyStorage, resultErr error) {
	dir, err := winfile.OpenDirectory(path, false)
	if err != nil {
		return nil, err
	}
	s := &nativeStorage{dir: dir, filename: filename, limit: limit}
	defer func() {
		if resultErr != nil {
			s.close()
		}
	}()
	s.lock, err = dir.OpenFile(lockname, true, true)
	if err != nil {
		return nil, err
	}
	if err := winfile.Lock(s.lock); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *nativeStorage) read() ([]byte, error) {
	f, err := s.dir.OpenFile(s.filename, false, false)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(s.limit)+1))
	return data, errors.Join(err, f.Close())
}
func (s *nativeStorage) write(data []byte) error {
	if len(data) > s.limit {
		return ErrCapacity
	}
	return s.dir.WriteAtomic(s.filename, data, true)
}
func (s *nativeStorage) close() error {
	var err error
	if s.lock != nil {
		err = s.lock.Close()
	}
	return errors.Join(err, s.dir.Close())
}
