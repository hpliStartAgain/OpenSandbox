// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alibaba/opensandbox/egress/pkg/mitmpassthrough"
	"github.com/stretchr/testify/require"
)

func TestFSBStaticPassthroughVaultRelay(t *testing.T) {
	h := newVaultPersistHarness(t)
	config, err := mitmpassthrough.Parse(`["*.Example.com."]`, true)
	require.NoError(t, err)
	h.srv.staticPassthrough = config
	h.readySubject(t, vaultTestUID, vaultTestIP)
	file := h.fileFor(vaultTestUID)
	rec := doVault(t, h.srv, http.MethodPost, vaultTestUID, vaultCredential(), "")
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "overlaps static passthrough")
	require.Zero(t, file.saveCalls)
	httpOnly := strings.Replace(vaultCredential(), `"hosts":`, `"schemes":["http"],"ports":[80],"hosts":`, 1)
	rec = doVault(t, h.srv, http.MethodPost, vaultTestUID, httpOnly, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	before := string(file.data)
	rec = doVault(t, h.srv, http.MethodPut, vaultTestUID, vaultPut("1"), "")
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "overlaps static passthrough")
	require.Equal(t, 1, file.saveCalls)
	require.Equal(t, before, string(file.data))
	require.EqualValues(t, 1, mustRevision(t, doVault(t, h.srv, http.MethodGet, vaultTestUID, "", "")))
}

func TestFSBStaticPassthroughVaultImport(t *testing.T) {
	for _, when := range []string{"before registration", "after registration"} {
		t.Run(when, func(t *testing.T) {
			h := newVaultPersistHarness(t)
			config, err := mitmpassthrough.Parse(`["api.example.com"]`, true)
			require.NoError(t, err)
			h.srv.staticPassthrough = config
			path := filepath.Join(t.TempDir(), "bundle.json")
			source := h.seedBundle(t, path)
			if when == "after registration" {
				rec := doAction(t, h.srv, bindBody(t, snapshotTestUID, snapshotTestIP, snapshotResumeR, snapshotResumeA, 1, vaultAllowPolicy()))
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			}
			rec := doAction(t, h.srv, snapshotBody(t, snapshotTestUID, snapshotResumeR, snapshotResumeA, "VAULT_IMPORT", path))
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), "overlaps static passthrough")
			require.Zero(t, h.fileFor(snapshotTestUID).saveCalls)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, source, got)
		})
	}
}

func TestFSBStaticPassthroughVaultRecovery(t *testing.T) {
	h := newVaultPersistHarness(t)
	config, err := mitmpassthrough.Parse(`["api.example.com"]`, true)
	require.NoError(t, err)
	h.srv.staticPassthrough = config
	h.seedVaultFile(vaultTestUID, testFenceR, testFenceA, 5, vaultCredential())
	file := h.fileFor(vaultTestUID)
	before := string(file.data)
	h.readySubject(t, vaultTestUID, vaultTestIP)
	require.Equal(t, []string{vaultTestUID}, mustStatus(t, h.srv).DegradedVaults)
	require.Equal(t, http.StatusNotFound, doVault(t, h.srv, http.MethodGet, vaultTestUID, "", "").Code)
	require.Equal(t, before, string(file.data))
}
