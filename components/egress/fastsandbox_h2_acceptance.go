//go:build osep0023h2acceptance

// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/alibaba/opensandbox/internal/version"
)

const fastSandboxPrivateH2Fixture = true

// Filled by the private image builder with the hash of the Dockerfile it used.
var h2FixtureDockerfileSHA256 = "unknown"

// ConfirmSubjectH2 has matched all four fields of the authenticated response.
// Keep only its non-secret projection, scoped to the same receiver socket.
func (s *fastSandboxSubjectSession) recordH2AcceptanceReceipt() error {
	record := struct {
		Capability              string `json:"capability"`
		SubjectStreams          int    `json:"subjectStreams"`
		ProcessStreams          int    `json:"processStreams"`
		ControlGenerationSHA256 string `json:"controlGenerationSHA256"`
		ImageSourceRevision     string `json:"imageSourceRevision"`
		ImageDockerfileSHA256   string `json:"imageDockerfileSHA256"`
	}{
		Capability:              "bound-h2-v1",
		SubjectStreams:          s.handoff.SubjectH2Streams,
		ProcessStreams:          s.handoff.ProcessH2Streams,
		ControlGenerationSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(s.handoff.ControlGeneration))),
		ImageSourceRevision:     version.GitCommit,
		ImageDockerfileSHA256:   h2FixtureDockerfileSHA256,
	}

	file, err := s.root.OpenFile(filepath.Join(s.directory, "h2-acceptance.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(record)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}
