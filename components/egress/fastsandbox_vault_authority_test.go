//go:build linux

// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/alibaba/opensandbox/egress/pkg/actionhandler"
	"github.com/alibaba/opensandbox/egress/pkg/mitmpassthrough"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/stretchr/testify/require"
)

func TestFastSandboxVaultAuthorityAcrossHandlerLoss(t *testing.T) {
	dir := t.TempDir()
	s, _ := newRealVaultTestServer(t, dir)
	binding := bindBody(t, vaultTestUID, vaultTestIP, testFenceR, testFenceA, 1, vaultAllowPolicy())
	send := func(s *fastSandboxPolicyServer, body string, proof actionhandler.SubjectAuthority) int {
		var msg map[string]any
		require.NoError(t, json.Unmarshal([]byte(body), &msg))
		msg["subjectAuthority"] = proof
		wire, err := json.Marshal(msg)
		require.NoError(t, err)
		return doAction(t, s, string(wire)).Code
	}
	proof := actionhandler.SubjectAuthority{Version: actionhandler.SubjectAuthorityVersion, HandlerInstanceID: s.instanceID, Sequence: 1, Kind: "confirmed-fresh", ProofID: "manager-grant"}
	require.Empty(t, mustStatus(t, s).SubjectAuthorityVersion)
	require.Equal(t, 409, send(s, binding, proof))
	s.requireVaultAuthority = true
	handoff := attachMutationReceiver(t, s)
	s.mu.Lock()
	s.subjectDrain.tlsAdmission = true
	s.mu.Unlock()
	require.Equal(t, actionhandler.SubjectAuthorityVersion, mustStatus(t, s).SubjectAuthorityVersion)
	require.Equal(t, 412, doAction(t, s, binding).Code)
	require.Equal(t, 200, send(s, binding, proof))
	checkMutationInstalled(t, s, handoff, vaultTestUID, testFenceR, testFenceA)
	require.Equal(t, 412, send(s, binding, proof))
	require.Equal(t, 201, doVault(t, s, http.MethodPost, vaultTestUID, vaultCredential(), "").Code)
	path := filepath.Join(dir, vaultTestUID+".json")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	digest := sha256.Sum256(data)

	t.Run("recover-active checks the destination Pool's TLS selectors", func(t *testing.T) {
		receiver, _ := newRealVaultTestServer(t, dir)
		receiver.requireVaultAuthority = true
		selectors, err := mitmpassthrough.Parse(`["*.example.com"]`, true)
		require.NoError(t, err)
		receiver.staticPassthrough = selectors
		attachMutationReceiver(t, receiver)
		receiver.mu.Lock()
		receiver.subjectDrain.tlsAdmission = true
		receiver.mu.Unlock()
		active := actionhandler.SubjectAuthority{
			Version: actionhandler.SubjectAuthorityVersion, HandlerInstanceID: receiver.instanceID,
			Sequence: 1, Kind: "recover-active", FileSHA256: hex.EncodeToString(digest[:]),
		}
		require.Equal(t, http.StatusServiceUnavailable, send(receiver, binding, active))
		_, registered := receiver.reg.Fence(subject.FromSandboxUID(vaultTestUID))
		require.False(t, registered)
		retained, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, data, retained)
	})
	restarted, _ := newRealVaultTestServer(t, dir)
	restarted.requireVaultAuthority = true
	second := attachMutationReceiver(t, restarted)
	restarted.mu.Lock()
	restarted.subjectDrain.tlsAdmission = true
	restarted.mu.Unlock()
	require.Equal(t, 412, send(restarted, binding, proof))
	proof.HandlerInstanceID = restarted.instanceID
	proof.Kind = "recover-empty"
	require.Equal(t, 503, send(restarted, binding, proof))
	require.Equal(t, 404, doVault(t, restarted, http.MethodGet, vaultTestUID, "", "").Code)
	proof.Kind, proof.ProofID, proof.FileSHA256 = "recover-active", "", hex.EncodeToString(digest[:])
	sealedSubject := subject.FromSandboxUID(vaultTestUID)
	require.NoError(t, restarted.vaultFiles.seal(sealedSubject))
	proof.Sequence++
	require.Equal(t, 503, send(restarted, binding, proof))
	require.True(t, restarted.vaultFiles.isSealed(sealedSubject))
	require.NoError(t, restarted.vaultFiles.unseal(sealedSubject))
	// An in-memory seal also remains authoritative if the marker disappears.
	restarted.mu.Lock()
	restarted.vaults[sealedSubject] = vaultEntry{sealed: true}
	restarted.mu.Unlock()
	proof.Sequence++
	require.Equal(t, 503, send(restarted, binding, proof))
	retainedBytes, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, data, retainedBytes)
	restarted.mu.Lock()
	require.True(t, restarted.vaults[sealedSubject].sealed)
	restarted.mu.Unlock()
	// A fresh process recovers the durable image after explicit unseal.
	restarted, _ = newRealVaultTestServer(t, dir)
	restarted.requireVaultAuthority = true
	second = attachMutationReceiver(t, restarted)
	restarted.mu.Lock()
	restarted.subjectDrain.tlsAdmission = true
	restarted.mu.Unlock()
	proof.HandlerInstanceID = restarted.instanceID
	proof.Sequence++
	require.Equal(t, 200, send(restarted, binding, proof))
	checkMutationInstalled(t, restarted, second, vaultTestUID, testFenceR, testFenceA)
	require.Equal(t, 200, doVault(t, restarted, http.MethodGet, vaultTestUID, "", "").Code)
	subj := subject.FromSandboxUID(vaultTestUID)
	restarted.mu.Lock()
	recoveredStore := restarted.vaults[subj].store
	restarted.mu.Unlock()
	decision, err := recoveredStore.FreezeForPolicy(restarted.vaultValidationPolicy(subj))
	require.NoError(t, err)
	require.EqualValues(t, 1, decision.Snapshot().Revision)
	// A syntactically valid but stale file or a missing record cannot grant empty.
	require.NoError(t, os.WriteFile(path, append(data, ' '), 0600))
	proof.Sequence++
	require.Equal(t, 503, send(restarted, binding, proof))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, append(data, ' '), got)
	require.NoError(t, os.Remove(path))
	proof.Sequence++
	require.Equal(t, 503, send(restarted, binding, proof))
	proof.Kind, proof.FileSHA256, proof.ProofID = "recover-empty", "", "manager-current-empty"
	proof.Sequence++
	require.Equal(t, 503, send(restarted, binding, proof))
	restarted.mu.Lock()
	retained := restarted.vaults[subject.FromSandboxUID(vaultTestUID)]
	restarted.mu.Unlock()
	require.True(t, retained.vaultStateUnknown)
	state, err := retained.store.Sanitized()
	require.NoError(t, err)
	require.EqualValues(t, 1, state.Revision)
	restarted, _ = newRealVaultTestServer(t, dir)
	restarted.requireVaultAuthority = true
	second = attachMutationReceiver(t, restarted)
	restarted.mu.Lock()
	restarted.subjectDrain.tlsAdmission = true
	restarted.mu.Unlock()
	proof.HandlerInstanceID = restarted.instanceID
	require.Equal(t, 200, send(restarted, binding, proof))
	checkMutationInstalled(t, restarted, second, vaultTestUID, testFenceR, testFenceA)
	require.Equal(t, 404, doVault(t, restarted, http.MethodGet, vaultTestUID, "", "").Code)
	old := proof
	proof.Sequence++
	proof.Kind, proof.ProofID = "retire", ""
	require.Equal(t, 200, send(restarted, removeBody(t, vaultTestUID, testFenceR, testFenceA), proof))
	require.Equal(t, 412, send(restarted, binding, old))
	proof.Sequence++
	proof.Kind, proof.ProofID = "known-empty-template", "grant"
	require.Equal(t, 400, send(restarted, binding, proof))
	proof.TemplateStateID = "immutable-checkpoint"
	require.Equal(t, 200, send(restarted, binding, proof))
}
