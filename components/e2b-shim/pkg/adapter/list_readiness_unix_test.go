//go:build linux || darwin

// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type readinessFileInfo struct {
	os.FileInfo
	stat syscall.Stat_t
}

func (f readinessFileInfo) Sys() any { return &f.stat }
func TestProtectedReadinessPath(t *testing.T) {
	dir, err := os.MkdirTemp(".", ".e16-trust-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	dir, _ = filepath.Abs(dir)
	parent := filepath.Join(dir, "protected")
	os.Mkdir(parent, 0700)
	file := filepath.Join(parent, "ready.json")
	os.WriteFile(file, []byte("{}"), 0600)
	accepts := func(path string, want bool) {
		t.Helper()
		f, err := openListReadiness(path)
		if f != nil {
			f.Close()
		}
		if (err == nil) != want {
			t.Fatalf("accepted=%v want=%v", err == nil, want)
		}
	}
	accepts(file, true)
	os.Chmod(file, 0400)
	accepts(file, true)
	os.Chmod(file, 0600)
	info, _ := os.Stat(file)
	st := *info.Sys().(*syscall.Stat_t)
	st.Uid = uint32(os.Geteuid() + 123)
	if trustedReadinessInfo(readinessFileInfo{info, st}, false) {
		t.Fatal("accepted foreign owner")
	}
	st = *info.Sys().(*syscall.Stat_t)
	st.Nlink = 2
	if trustedReadinessInfo(readinessFileInfo{info, st}, false) {
		t.Fatal("accepted hard link")
	}
	os.Chmod(file, 0640)
	accepts(file, false)
	os.Chmod(file, 0600)
	os.Chmod(parent, 0770)
	accepts(file, false)
	os.Chmod(parent, 0700)
	link := filepath.Join(dir, "file-link")
	os.Symlink(file, link)
	accepts(link, false)
	linkdir := filepath.Join(dir, "dir-link")
	os.Symlink(parent, linkdir)
	accepts(filepath.Join(linkdir, "ready.json"), false)
	accepts(parent, false)
	accepts("relative/ready.json", false)
	hard := filepath.Join(parent, "hard")
	if os.Link(file, hard) == nil {
		accepts(file, false)
		os.Remove(hard)
	}
	accepts(file, true)
}
