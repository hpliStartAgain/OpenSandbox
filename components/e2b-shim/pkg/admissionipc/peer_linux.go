// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package admissionipc

import (
	"net"
	"os"
	"syscall"
)

func sameUID(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return ErrUnavailable
	}
	valid := false
	err = raw.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		valid = e == nil && cred.Uid == uint32(os.Geteuid())
	})
	if err != nil || !valid {
		return ErrUnavailable
	}
	return nil
}
