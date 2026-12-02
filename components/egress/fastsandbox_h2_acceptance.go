//go:build osep0023h2acceptance

// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"syscall"

	"github.com/alibaba/opensandbox/egress/pkg/revision"

	"github.com/alibaba/opensandbox/internal/version"
)

const fastSandboxPrivateH2Fixture = true

type h2AcceptanceFile struct {
	receiptInfo os.FileInfo
}

// Filled by the private image builder with the hash of the Dockerfile it used.
var h2FixtureDockerfileSHA256 = "unknown"

// ConfirmSubjectH2 has matched all four fields of the authenticated response.
// The launcher owns this record and its parent. The child owns only the
// sibling session directory that contains the listening socket.
func (s *fastSandboxSubjectSession) recordH2AcceptanceReceipt() error {
	parent, err := s.root.Stat(".")
	if err != nil || !s.parentMatches() {
		return revision.ErrTransportUnavailable
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() || s.cfg.uid == os.Geteuid() || s.cfg.uid == 0 {
		return revision.ErrTransportUnavailable
	}
	record := struct {
		Capability              string `json:"capability"`
		SubjectStreams          int    `json:"subjectStreams"`
		ProcessStreams          int    `json:"processStreams"`
		SocketPathSHA256        string `json:"socketPathSHA256"`
		ControlGenerationSHA256 string `json:"controlGenerationSHA256"`
		ImageSourceRevision     string `json:"imageSourceRevision"`
		ImageDockerfileSHA256   string `json:"imageDockerfileSHA256"`
	}{
		Capability:              "bound-h2-v1",
		SubjectStreams:          s.handoff.SubjectH2Streams,
		ProcessStreams:          s.handoff.ProcessH2Streams,
		SocketPathSHA256:        fmt.Sprintf("%x", sha256.Sum256([]byte(s.handoff.SocketPath))),
		ControlGenerationSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(s.handoff.ControlGeneration))),
		ImageSourceRevision:     version.GitCommit,
		ImageDockerfileSHA256:   h2FixtureDockerfileSHA256,
	}

	name := s.directory + ".h2-acceptance.json"
	file, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	s.receiptInfo, err = file.Stat()
	if err != nil {
		_ = file.Close()
		_ = s.root.Remove(name)
		return err
	}
	err = json.NewEncoder(file).Encode(record)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (s *fastSandboxSubjectSession) removeH2AcceptanceReceipt() error {
	if s.receiptInfo == nil {
		return nil
	}
	name := s.directory + ".h2-acceptance.json"
	info, err := s.root.Lstat(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !os.SameFile(s.receiptInfo, info) || s.root.Remove(name) != nil {
		return revision.ErrTransportUnavailable
	}
	return nil
}
