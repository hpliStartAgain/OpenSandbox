// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package admissionipc

import (
	"net"
	"os"
	"syscall"
	"unsafe"
)

func sameUID(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return ErrUnavailable
	}
	valid := false
	err = raw.Control(func(fd uintptr) {
		// Darwin SOL_LOCAL/LOCAL_PEERCRED returns struct xucred (ucred.h).
		var cred struct {
			Version, UID uint32
			Groups       int16
			Pad          uint16
			IDs          [16]uint32
		}
		size := uint32(unsafe.Sizeof(cred))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 1,
			uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&size)), 0)
		valid = e == 0 && size >= 8 && cred.Version == 0 && cred.UID == uint32(os.Geteuid())
	})
	if err != nil || !valid {
		return ErrUnavailable
	}
	return nil
}
