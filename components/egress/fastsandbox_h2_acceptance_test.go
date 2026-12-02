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
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/revision"
	"github.com/alibaba/opensandbox/internal/version"
	"github.com/stretchr/testify/require"
)

func TestPrivateH2EvidenceRequiresExactReceipt(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(fmt.Sprintf("mismatch=%t", mismatch), func(t *testing.T) {
			cfg := subjectTestOwner(t).cfg
			cfg.tlsAdmission, cfg.subjectH2Streams, cfg.processH2Streams = true, 2, 3
			s, err := newFastSandboxSubjectSession(cfg)
			require.NoError(t, err)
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
			data, readErr := s.root.ReadFile(filepath.Join(s.directory, "h2-acceptance.json"))
			if mismatch {
				require.ErrorIs(t, readyErr, revision.ErrInvalidTransportResponse)
				require.True(t, errors.Is(readErr, os.ErrNotExist))
				return
			}
			require.NoError(t, readyErr)
			require.NoError(t, readErr)
			var receipt map[string]any
			require.NoError(t, json.Unmarshal(data, &receipt))
			require.Equal(t, map[string]any{
				"capability": "bound-h2-v1", "subjectStreams": float64(2), "processStreams": float64(3),
				"imageSourceRevision": version.GitCommit, "imageDockerfileSHA256": h2FixtureDockerfileSHA256,
				"controlGenerationSHA256": fmt.Sprintf("%x", sha256.Sum256([]byte(s.handoff.ControlGeneration))),
			}, receipt)
		})
	}
}
