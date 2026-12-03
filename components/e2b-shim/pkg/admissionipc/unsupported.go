// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

//go:build !linux && !darwin

package admissionipc

import (
	"net"
	"os"
)

func secureDir(string, bool) error           { return ErrUnavailable }
func secureSocket(string) error              { return ErrUnavailable }
func lockDirectory(string) (*os.File, error) { return nil, ErrUnavailable }
func sameUID(*net.UnixConn) error            { return ErrUnavailable }
