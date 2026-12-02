//go:build linux

// Copyright 2026 The OpenSandbox Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/mitmpassthrough"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

// newRealVaultTestServer assembles the standard test server wired to real
// AtomicPolicyFile storage under dir.
func newRealVaultTestServer(t *testing.T, dir string) (*fastSandboxPolicyServer, *subject.MemoryRegistry) {
	t.Helper()
	srv, reg, _ := fastSandboxTestServer(t)
	vp, err := newVaultPersistence(dir)
	require.NoError(t, err)
	srv.SetVaultFiles(vp)
	return srv, reg
}

func TestFastSandboxCredentialBoundPreRegistrationVaultImport(t *testing.T) {
	dir := t.TempDir()
	start := func(selectors string) *fastSandboxPolicyServer {
		s, _ := newRealVaultTestServer(t, dir)
		config, err := mitmpassthrough.Parse(selectors, true)
		require.NoError(t, err)
		s.staticPassthrough = config
		s.startSubjectDrainWithTLSAdmission(true)
		t.Cleanup(func() { s.subjectDrain.cancel(); <-s.subjectDrain.done })
		return s
	}
	s := start(`[]`)
	subj := subject.FromSandboxUID(testUID)
	file, err := s.vaultFiles.pathFor(subj)
	require.NoError(t, err)
	marker, err := s.vaultFiles.markerFor(subj)
	require.NoError(t, err)
	source := filepath.Join(t.TempDir(), "bundle.json")
	restore := func(uid, runtimeID, attachmentID string, revision int64, body credentialvault.VaultFileBody) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := credentialvault.EncodeVaultFile("source-runtime", "source-attachment", revision, body)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(source, raw, 0600))
		return doAction(t, s, snapshotBody(t, uid, runtimeID, attachmentID, "VAULT_IMPORT", source))
	}
	replay := func(revision int64, body credentialvault.VaultFileBody) *httptest.ResponseRecorder {
		return restore(testUID, testFenceR, testFenceA, revision, body)
	}
	vault := func() credentialvault.VaultFileBody {
		body := bundleVaultBody(t)
		body.Credentials = append(body.Credentials, credentialvault.Credential{
			Name: "spare", Source: []byte(`{"type":"inline","value":"unused-fixture-a"}`),
		})
		return body
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		return data
	}
	require.Equal(t, http.StatusOK, replay(7, vault()).Code)
	original := append(read(file), '\n') // Also detect rewriting an equivalent file with canonical formatting.
	require.NoError(t, os.WriteFile(file, original, 0600))
	require.NoError(t, s.vaultFiles.seal(subj))
	seal := read(marker)
	s.subjectDrain.cancel()
	<-s.subjectDrain.done
	s = start(`["*.example.com"]`) // Fresh Pool configuration and registry, sharing only persisted state.
	unchanged := func() {
		t.Helper()
		require.True(t, bytes.Equal(original, read(file)), "destination file changed")
		require.True(t, bytes.Equal(seal, read(marker)), "seal changed")
	}

	rec := replay(7, vault())
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "overlaps static passthrough")
	unchanged()
	_, registered := s.reg.Get(subj)
	require.False(t, registered)

	changed := vault()
	changed.Credentials[1].Source = []byte(`{"type":"inline","value":"unused-fixture-b"}`)
	rec = replay(7, changed)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.NotContains(t, rec.Body.String(), "unused-fixture")
	unchanged()
	changedBinding := vault()
	changedBinding.Bindings[0].Match.Paths = []string{"/changed"}
	require.Equal(t, http.StatusConflict, replay(7, changedBinding).Code)
	require.Equal(t, http.StatusOK, replay(6, changed).Code)
	unchanged()
	s.subjectDrain.cancel()
	<-s.subjectDrain.done
	s = start(`["reserved.example.org"]`)
	require.Equal(t, http.StatusOK, restore("other-uid", testFenceR, testFenceA, 7, changed).Code)
	unchanged()

	equivalent := vault()
	equivalent.Credentials[1].Source = []byte(`{ "value": "unused-fixture-a" }`) // default inline source
	equivalent.Credentials[0], equivalent.Credentials[1] = equivalent.Credentials[1], equivalent.Credentials[0]
	equivalent.Bindings[0].Match.Hosts = []string{"API.EXAMPLE.COM"}
	require.Equal(t, http.StatusOK, replay(7, equivalent).Code)
	require.True(t, bytes.Equal(original, read(file)))
	require.NoFileExists(t, marker)

	// Simulate a retry with the marker already gone but its directory sync
	// unconfirmed. Success must require the storage backend to confirm removal.
	newFile := s.vaultFiles.newFile
	s.vaultFiles.newFile = func(path string) (vaultFileStore, error) {
		if path == marker {
			return nil, os.ErrPermission
		}
		return newFile(path)
	}
	require.Equal(t, http.StatusServiceUnavailable, replay(7, equivalent).Code)
	require.True(t, bytes.Equal(original, read(file)))
	require.Equal(t, http.StatusServiceUnavailable, replay(8, changed).Code)
	advanced := read(file)
	vf, _, err := credentialvault.DecodeVaultFile(advanced)
	require.NoError(t, err)
	require.EqualValues(t, 8, vf.Revision)
	s.vaultFiles.newFile = newFile
	require.Equal(t, http.StatusOK, replay(8, changed).Code)
	require.True(t, bytes.Equal(advanced, read(file)))

	// A lower revision may legitimately transfer to a different unregistered
	// attachment, even when the runtime ID did not change.
	require.NoError(t, s.vaultFiles.seal(subj))
	require.Equal(t, http.StatusOK, restore(testUID, testFenceR, "new-attachment", 2, changed).Code)
	vf, _, err = credentialvault.DecodeVaultFile(read(file))
	require.NoError(t, err)
	require.EqualValues(t, 2, vf.Revision)
	require.Equal(t, testFenceR, vf.Incarnation)
	require.Equal(t, "new-attachment", vf.AttachmentID)
	require.NoFileExists(t, marker)

	require.NoError(t, s.vaultFiles.seal(subj))
	original = []byte("{unreadable")
	require.NoError(t, os.WriteFile(file, original, 0600))
	require.Equal(t, http.StatusServiceUnavailable, replay(8, changed).Code)
	unchanged()
}

// TestVaultPersistenceRealFileEndToEnd runs the persistence story on real
// AtomicPolicyFile storage: write lands as a file, a new server generation
// reloads it at SET_BINDING, a corrupt file degrades until a write recovers.
func TestVaultPersistenceRealFileEndToEnd(t *testing.T) {
	dir := t.TempDir()
	srv, _ := newRealVaultTestServer(t, dir)

	s := subject.FromSandboxUID(vaultTestUID)
	rec := doAction(t, srv, bindBody(t, vaultTestUID, vaultTestIP, testFenceR, testFenceA, 1, vaultAllowPolicy()))
	require.Equal(t, http.StatusOK, rec.Code)
	rec = doAction(t, srv, hookBody(t, vaultTestUID, testFenceR, testFenceA, constants.HookDataPlaneReady))
	require.Equal(t, http.StatusOK, rec.Code)

	// Relay create → the committed file exists on disk, stamped with the
	// owning runtime instance.
	rec = doVault(t, srv, http.MethodPost, vaultTestUID, vaultCredential(), "")
	require.Equal(t, http.StatusCreated, rec.Code)
	path := filepath.Join(dir, vaultTestUID+".json")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	vf, _, err := credentialvault.DecodeVaultFile(raw)
	require.NoError(t, err)
	assert.Equal(t, testFenceR, vf.Incarnation)
	assert.Equal(t, int64(1), vf.Revision)

	// A new server generation (egress restart): the replayed SET_BINDING
	// reloads the committed file — same incarnation, revision continuity.
	srv2, _ := newRealVaultTestServer(t, dir)
	rec = doAction(t, srv2, bindBody(t, vaultTestUID, vaultTestIP, testFenceR, testFenceA, 1, vaultAllowPolicy()))
	require.Equal(t, http.StatusOK, rec.Code)
	rec = doAction(t, srv2, hookBody(t, vaultTestUID, testFenceR, testFenceA, constants.HookDataPlaneReady))
	require.Equal(t, http.StatusOK, rec.Code)
	rec = doVault(t, srv2, http.MethodGet, vaultTestUID, "", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"revision":1`)
	assert.Equal(t, http.StatusOK, doRequest(t, srv2, http.MethodGet, "/healthz", "").Code)

	// A corrupt file degrades the subject at the NEXT registration: policy
	// enforcement continues, the actions status payload lists it, and a
	// successful relay write clears the degradation. healthz stays green —
	// a per-subject degradation is never a process-health failure.
	require.NoError(t, os.WriteFile(path, []byte("{corrupt"), 0o600))
	srv3, reg3 := newRealVaultTestServer(t, dir)
	rec = doAction(t, srv3, bindBody(t, vaultTestUID, vaultTestIP, testFenceR, testFenceA, 1, vaultAllowPolicy()))
	require.Equal(t, http.StatusOK, rec.Code)
	rec = doAction(t, srv3, hookBody(t, vaultTestUID, testFenceR, testFenceA, constants.HookDataPlaneReady))
	require.Equal(t, http.StatusOK, rec.Code)
	state, ok := reg3.Get(s)
	require.True(t, ok)
	assert.Equal(t, subject.StateActive, state, "policy enforcement is unaffected by a degraded vault")
	assert.Equal(t, http.StatusOK, doRequest(t, srv3, http.MethodGet, "/healthz", "").Code)
	status := mustStatus(t, srv3)
	require.Equal(t, []string{vaultTestUID}, status.DegradedVaults)

	rec = doVault(t, srv3, http.MethodPut, vaultTestUID, vaultFullBody(), "")
	require.Equal(t, http.StatusCreated, rec.Code, "the successful write clears the degradation")
	assert.Equal(t, http.StatusOK, doRequest(t, srv3, http.MethodGet, "/healthz", "").Code)
	status = mustStatus(t, srv3)
	assert.Empty(t, status.DegradedVaults)
	rec = doVault(t, srv3, http.MethodGet, vaultTestUID, "", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"revision":1`)

	// REMOVE_BINDING purges memory + file (terminal).
	rec = doAction(t, srv3, removeBody(t, vaultTestUID, testFenceR, testFenceA))
	require.Equal(t, http.StatusOK, rec.Code)
	_, err = os.Lstat(path)
	assert.True(t, os.IsNotExist(err))
}

func TestVaultV2ReloadUsesRealFileAndNeverDowngrades(t *testing.T) {
	for _, state := range []credentialvault.FileState{credentialvault.FileStateActive, credentialvault.FileStateDeleted} {
		t.Run(string(state), func(t *testing.T) {
			dir := t.TempDir()
			uid := vaultTestUID
			revision := int64(7)
			body := bundleVaultBody(t)
			if state == credentialvault.FileStateDeleted {
				revision = 0
				body = emptyVaultFileBody()
			}
			raw := encodeVaultV2Fixture(t, state, revision, 12, "", body)
			path := filepath.Join(dir, uid+".json")
			require.NoError(t, os.WriteFile(path, raw, 0o600))

			srv, _ := newRealVaultTestServer(t, dir)
			require.Equal(t, http.StatusOK, doAction(t, srv, bindBody(t, uid, vaultTestIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
			require.Equal(t, http.StatusOK, doAction(t, srv, hookBody(t, uid, testFenceR, testFenceA, constants.HookRuntimeReady)).Code)
			require.Equal(t, http.StatusOK, doAction(t, srv, hookBody(t, uid, testFenceR, testFenceA, constants.HookDataPlaneReady)).Code)

			get := doVault(t, srv, http.MethodGet, uid, "", "")
			if state == credentialvault.FileStateActive {
				require.Equal(t, http.StatusOK, get.Code)
				assert.Contains(t, get.Body.String(), `"revision":7`)
			} else {
				require.Equal(t, http.StatusNotFound, get.Code)
			}
			assert.Equal(t, http.StatusConflict, doVault(t, srv, http.MethodPost, uid, vaultCredential(), "").Code)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, raw, got, "real persisted v2 bytes survive reload and rejected mutation")
		})
	}
}
