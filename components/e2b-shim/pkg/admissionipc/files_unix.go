// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

//go:build linux || darwin

package admissionipc

import (
	"os"
	"path/filepath"
	"syscall"
)

func secureDir(dir string, create bool) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return ErrUnavailable
	}
	// All ancestors must be real directories controlled by this UID or root.
	// Root-owned sticky temp directories are allowed for disposable fixtures.
	parent := filepath.Dir(dir)
	for p := parent; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() {
			return ErrUnavailable
		}
		s := st.Sys().(*syscall.Stat_t)
		if s.Uid != uint32(os.Geteuid()) && s.Uid != 0 {
			return ErrUnavailable
		}
		if st.Mode().Perm()&0022 != 0 && !(s.Uid == 0 && st.Mode()&os.ModeSticky != 0) {
			return ErrUnavailable
		}
		if p == "/" {
			break
		}
	}
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return ErrUnavailable
		}
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return ErrUnavailable
	}
	return nil
}

func secureSocket(path string) error {
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return ErrUnavailable
	}
	return nil
}

func lockDirectory(dir string) (*os.File, error) {
	fd, err := syscall.Open(filepath.Join(dir, "router.lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "router.lock")
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, ErrUnavailable
	}
	if syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
