//go:build linux || darwin

// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var errListReadinessPath = errors.New("adapter: untrusted list readiness path")

func trustedReadinessInfo(info os.FileInfo, directory bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if directory {
		return info.IsDir() && info.Mode().Perm()&0022 == 0
	}
	return info.Mode().IsRegular() && (info.Mode().Perm() == 0400 || info.Mode().Perm() == 0600) && st.Nlink == 1
}

// Every ancestor is checked through anchored directory handles. No shared
// writable directory or symlink is an accepted deployment trust boundary.
func openListReadiness(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errListReadinessPath
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, errListReadinessPath
	}
	defer func() { root.Close() }()
	st, err := root.Stat(".")
	if err != nil || !trustedReadinessInfo(st, true) {
		return nil, errListReadinessPath
	}
	for _, part := range parts[:len(parts)-1] {
		before, err := root.Lstat(part)
		if err != nil || !trustedReadinessInfo(before, true) {
			return nil, errListReadinessPath
		}
		next, err := root.OpenRoot(part)
		if err != nil {
			return nil, errListReadinessPath
		}
		opened, e1 := next.Stat(".")
		after, e2 := root.Lstat(part)
		if e1 != nil || e2 != nil || !trustedReadinessInfo(opened, true) || !trustedReadinessInfo(after, true) || !os.SameFile(before, opened) || !os.SameFile(opened, after) {
			next.Close()
			return nil, errListReadinessPath
		}
		root.Close()
		root = next
	}
	name := parts[len(parts)-1]
	before, err := root.Lstat(name)
	if err != nil || !trustedReadinessInfo(before, false) {
		return nil, errListReadinessPath
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errListReadinessPath
	}
	opened, e1 := f.Stat()
	after, e2 := root.Lstat(name)
	if e1 != nil || e2 != nil || !trustedReadinessInfo(opened, false) || !trustedReadinessInfo(after, false) || !os.SameFile(before, opened) || !os.SameFile(opened, after) {
		f.Close()
		return nil, errListReadinessPath
	}
	return f, nil
}
