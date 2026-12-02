//go:build osep0023h2acceptance

// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/revision"
	"github.com/alibaba/opensandbox/internal/version"
	"github.com/stretchr/testify/require"
)

func TestPrivateH2EvidenceRequiresExactReceipt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("receipt ownership requires a distinct unprivileged receiver")
	}
	for _, mismatch := range []bool{false, true} {
		t.Run(fmt.Sprintf("mismatch=%t", mismatch), func(t *testing.T) {
			cfg := subjectTestOwner(t).cfg
			cfg.tlsAdmission, cfg.subjectH2Streams, cfg.processH2Streams = true, 2, 3
			cfg.uid, cfg.gid = 65534, 65534
			require.NoError(t, os.Chmod(cfg.parent, 0711))
			s, err := newFastSandboxSubjectSession(cfg)
			require.NoError(t, err)
			receiptName := s.directory + ".h2-acceptance.json"
			t.Cleanup(func() {
				_, err := os.Lstat(filepath.Join(cfg.parent, receiptName))
				require.ErrorIs(t, err, os.ErrNotExist)
			})
			t.Cleanup(func() { require.NoError(t, s.close()) })

			listener, err := net.Listen("unix", s.handoff.SocketPath)
			require.NoError(t, err)
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v2/subjects/lifecycle-status":
					_, _ = io.WriteString(w, `{"lastSequence":0,"operation":null,"commandDigest":null,"result":null}`)
				case "/v2/subjects/h2-capability":
					data, _ := io.ReadAll(r.Body)
					receipt := string(data)
					if mismatch {
						receipt = strings.Replace(receipt, `"processStreams":3`, `"processStreams":2`, 1)
					}
					_, _ = io.WriteString(w, receipt)
				default:
					http.NotFound(w, r)
				}
			})}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(func() { _ = server.Close() })

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			readyErr := s.waitReady(ctx)
			data, readErr := s.root.ReadFile(receiptName)
			if mismatch {
				require.ErrorIs(t, readyErr, revision.ErrInvalidTransportResponse)
				require.True(t, errors.Is(readErr, os.ErrNotExist))
				return
			}
			require.NoError(t, readyErr)
			require.NoError(t, readErr)
			info, err := s.root.Lstat(receiptName)
			require.NoError(t, err)
			require.True(t, info.Mode().IsRegular())
			require.Equal(t, os.FileMode(0600), info.Mode().Perm())
			require.Equal(t, uint32(os.Geteuid()), info.Sys().(*syscall.Stat_t).Uid)
			require.Equal(t, uint32(os.Geteuid()), s.parentInfo.Sys().(*syscall.Stat_t).Uid)
			require.Zero(t, s.parentInfo.Mode().Perm()&0022)
			require.True(t, subjectSessionOwner(s.directoryInfo, cfg.uid, cfg.gid))
			require.NotEqual(t, info.Sys().(*syscall.Stat_t).Uid, uint32(cfg.uid))
			_, err = s.root.Lstat(filepath.Join(s.directory, "h2-acceptance.json"))
			require.ErrorIs(t, err, os.ErrNotExist)
			var receipt map[string]any
			require.NoError(t, json.Unmarshal(data, &receipt))
			require.Equal(t, map[string]any{
				"capability": "bound-h2-v1", "subjectStreams": float64(2), "processStreams": float64(3),
				"imageSourceRevision": version.GitCommit, "imageDockerfileSHA256": h2FixtureDockerfileSHA256,
				"socketPathSHA256":        fmt.Sprintf("%x", sha256.Sum256([]byte(s.handoff.SocketPath))),
				"controlGenerationSHA256": fmt.Sprintf("%x", sha256.Sum256([]byte(s.handoff.ControlGeneration))),
			}, receipt)
		})
	}
}

func TestPrivateH2EvidenceRejectsReceiverOwnedParent(t *testing.T) {
	cfg := subjectTestOwner(t).cfg
	s, err := newFastSandboxSubjectSession(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.close()) })
	require.ErrorIs(t, s.recordH2AcceptanceReceipt(), revision.ErrTransportUnavailable)
	_, err = s.root.Lstat(s.directory + ".h2-acceptance.json")
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestPrivateH2CleanupPreservesReplacedReceipt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("receipt ownership requires a distinct unprivileged receiver")
	}
	cfg := subjectTestOwner(t).cfg
	cfg.uid, cfg.gid = 65534, 65534
	require.NoError(t, os.Chmod(cfg.parent, 0711))
	s, err := newFastSandboxSubjectSession(cfg)
	require.NoError(t, err)
	require.NoError(t, s.recordH2AcceptanceReceipt())
	name := s.directory + ".h2-acceptance.json"
	// A launcher-side replacement must survive cleanup of the previous file.
	require.NoError(t, s.root.Rename(name, name+".previous"))
	require.NoError(t, s.root.WriteFile(name, []byte("replacement"), 0600))
	require.ErrorIs(t, s.close(), revision.ErrTransportUnavailable)
	data, err := os.ReadFile(filepath.Join(cfg.parent, name))
	require.NoError(t, err)
	require.Equal(t, "replacement", string(data))
}
