//go:build !linux && !darwin

// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter

import (
	"errors"
	"os"
)

func openListReadiness(string) (*os.File, error) {
	return nil, errors.New("adapter: protected list readiness is unsupported on this OS")
}
