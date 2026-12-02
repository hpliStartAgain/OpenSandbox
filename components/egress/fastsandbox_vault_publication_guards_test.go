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
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/stretchr/testify/require"
)

func TestFastSandboxVaultPublicationGuards(t *testing.T) {
	h := newVaultPersistHarness(t)
	subj := h.snapshotSubject(t)
	otherUID := "other-subject"
	h.readySubject(t, otherUID, "10.9.1.6")
	s := h.srv
	candidate := &vaultPublication{}
	s.subjectDrain = &fastSandboxSubjectDrain{
		tlsAdmission:  true,
		vaultWriters:  map[subject.Subject]*vaultWriteTicket{subj: {publication: candidate}},
		registrations: map[subject.Subject]uint64{subj: 1},
	}
	policyRevision := s.policies[subj].revision
	original := append([]byte(nil), h.fileFor(snapshotTestUID).data...)
	vaultSource, policySource := mutationBundles(t, 3)
	target := filepath.Join(t.TempDir(), "bundle.json")
	for _, transfer := range []struct{ op, path string }{
		{"VAULT_IMPORT", vaultSource}, {"POLICY_IMPORT", policySource},
		{"VAULT_EXPORT", target}, {"POLICY_EXPORT", target},
	} {
		w := doAction(t, s, snapshotBody(t, snapshotTestUID, testFenceR, testFenceA, transfer.op, transfer.path))
		require.Equal(t, http.StatusServiceUnavailable, w.Code, transfer.op)
		require.Contains(t, w.Body.String(), errVaultPublicationPending.Error())
	}
	require.False(t, h.fakeForPath(target).exists)
	require.False(t, s.vaultSealedLocked(subj))
	require.False(t, s.policies[subj].sealed)
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		w := doPolicy(t, s, method, snapshotTestUID, policyPutDoc(policyAllowAlt(), 0, false, false), "")
		require.Equal(t, http.StatusServiceUnavailable, w.Code, method)
		require.Contains(t, w.Body.String(), errVaultPublicationPending.Error())
	}
	require.Equal(t, http.StatusOK, doPolicy(t, s, http.MethodPut, otherUID, policyPutDoc(policyAllowAlt(), 0, false, false), "").Code)
	require.Equal(t, policyRevision, s.policies[subj].revision)
	require.Equal(t, original, h.fileFor(snapshotTestUID).data)
	require.ErrorIs(t, s.applyAlwaysOverlay(nil, nil), errVaultPublicationPending)
	require.Zero(t, h.nft.reloadCalls)
	w := readinessHook(t, s, snapshotTestUID, testFenceR, testFenceA)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Contains(t, w.Body.String(), errVaultPublicationPending.Error())

	active := func() int {
		w := httptest.NewRecorder()
		s.handleCredentialVaultActive(w, httptest.NewRequest(http.MethodGet, "/credential-vault/_active?clientIp="+snapshotTestIP, nil))
		return w.Code
	}
	require.Equal(t, http.StatusOK, active(), "previously published vault is readable during Prepare")
	candidate.committing = true
	require.Equal(t, http.StatusServiceUnavailable, active())
	delete(s.subjectDrain.vaultWriters, subj)
	require.Equal(t, http.StatusOK, active())
	require.NoError(t, s.applyAlwaysOverlay(nil, nil))
	require.Equal(t, 1, h.nft.reloadCalls)
}

func TestFastSandboxVaultPublicationExportOrder(t *testing.T) {
	for _, op := range []string{"VAULT_EXPORT", "POLICY_EXPORT"} {
		t.Run(op, func(t *testing.T) {
			h := newVaultPersistHarness(t)
			subj := h.snapshotSubject(t)
			s := h.srv
			s.subjectDrain = &fastSandboxSubjectDrain{
				tlsAdmission: true, current: &fastSandboxSubjectEpoch{ctx: context.Background()},
				fences:        map[subject.Subject]subject.Fencing{subj: s.subjFence[subj]},
				registrations: map[subject.Subject]uint64{subj: 1},
			}
			target := filepath.Join(t.TempDir(), "bundle.json")
			var bundle *fakeVaultFile
			if op == "POLICY_EXPORT" {
				targetFile, err := s.policyFiles.newFile(target)
				require.NoError(t, err)
				bundle = targetFile.(*fakeVaultFile)
			} else {
				bundle = h.fakeForPath(target)
			}
			// During the driver-owned copy, the transaction must reject a new
			// candidate before altering the source file or sending to a child.
			bundle.onSave = func() {
				w := doVault(t, s, http.MethodDelete, snapshotTestUID, "", "")
				require.Equal(t, http.StatusServiceUnavailable, w.Code)
				require.Contains(t, w.Body.String(), errSubjectExportInProgress.Error())
			}
			seal := false
			body := snapshotBody(t, snapshotTestUID, testFenceR, testFenceA, op, target, &seal)
			w := doAction(t, s, body)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Equal(t, 1, bundle.saveCalls)
			require.Empty(t, s.snapshotExports)

			// A same-fence registration that takes over during a copy may
			// export immediately. The old callback cannot seal or release it.
			bundle.onSave = func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.subjectDrain.registrations[subj]++
				_, err := s.reserveSnapshotExportLocked(subj)
				require.NoError(t, err)
			}
			w = doAction(t, s, snapshotBody(t, snapshotTestUID, testFenceR, testFenceA, op, target))
			require.Equal(t, http.StatusConflict, w.Code)
			require.False(t, s.vaultSealedLocked(subj))
			require.False(t, s.policies[subj].sealed)
			require.True(t, s.snapshotExportingLocked(subj))
		})
	}
}
