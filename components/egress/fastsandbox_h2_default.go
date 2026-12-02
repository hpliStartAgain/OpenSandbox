//go:build !osep0023h2acceptance

// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

const fastSandboxPrivateH2Fixture = false

type h2AcceptanceFile struct{}

func (*fastSandboxSubjectSession) recordH2AcceptanceReceipt() error { return nil }

func (*fastSandboxSubjectSession) removeH2AcceptanceReceipt() error { return nil }
