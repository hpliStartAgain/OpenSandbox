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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/actionhandler"
	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/mitmproxy"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/revision"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/stretchr/testify/require"
)

func attachMutationReceiver(t *testing.T, s *fastSandboxPolicyServer) *mitmproxy.SubjectRevisionIPCConfig {
	t.Helper()
	o := subjectTestOwner(t)
	launch, configs := subjectAddonLauncher(t, o)
	child, err := o.launch(context.Background(), mitmproxy.Config{}, launch)
	require.NoError(t, err)
	o.attach(s, child)
	t.Cleanup(o.stopDrain)
	return (*configs)[0].SubjectRevisionIPC
}

func mutationPersistence(t *testing.T, s *fastSandboxPolicyServer) {
	t.Helper()
	s.policyFiles.newFile = func(path string) (vaultFileStore, error) { return policy.NewAtomicPolicyFile(path) }
	vp, err := newVaultPersistence(filepath.Join(t.TempDir(), "vault"))
	require.NoError(t, err)
	s.SetVaultFiles(vp)
}

// Build the expectation from committed state, independently of the producer
// mirror. Reading only that mirror would let a missed producer pass silently.
func committedMutationSnapshot(t *testing.T, s *fastSandboxPolicyServer, uid string) *fastSandboxSubjectSnapshot {
	t.Helper()
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	subj := subject.FromSandboxUID(uid)
	var active credentialvault.ActiveSnapshot
	if entry := s.vaults[subj]; entry.store != nil {
		var err error
		active, err = entry.store.ActiveSnapshot()
		require.True(t, err == nil || errors.Is(err, credentialvault.ErrNotFound))
	}
	var epoch int64
	if entry := s.policies[subj]; entry != nil {
		epoch = entry.revision
	}
	payload, err := credentialvault.MarshalDecisionSnapshot(active, epoch)
	require.NoError(t, err)
	return &fastSandboxSubjectSnapshot{payload: payload, vaultRevision: active.Revision, policyEpoch: epoch}
}

func checkMutationInstalled(t *testing.T, s *fastSandboxPolicyServer, h *mitmproxy.SubjectRevisionIPCConfig, uid, runtimeID, attachmentID string) revision.Identity {
	t.Helper()
	want := committedMutationSnapshot(t, s, uid)
	requireSnapshotContent(t, want, latestSubjectSnapshot(t, s, uid))
	return waitSubjectInstalled(t, h, lifecycleTarget(t, uid, runtimeID, attachmentID), want)
}

func TestFastSandboxSubjectSnapshotMutationLegacyVault(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		t.Run(fmt.Sprint(persistent), func(t *testing.T) {
			s, _, _ := fastSandboxTestServer(t)
			if persistent {
				mutationPersistence(t, s)
			}
			h := attachMutationReceiver(t, s)
			require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
			checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
			for _, tc := range []struct {
				method, body string
				code         int
				revision     int64
			}{
				{http.MethodPost, vaultCredential(), 201, 1},
				{http.MethodPut, vaultPut("1"), 200, 2},
				{http.MethodDelete, "", 204, 0},
			} {
				rec := doVault(t, s, tc.method, testUID, tc.body, "")
				require.Equal(t, tc.code, rec.Code, rec.Body.String())
				active := checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
				require.Equal(t, tc.revision, active.VaultRevision)
			}
		})
	}
}

func TestFastSandboxAbsentVaultDeleteRequiresCurrentEmptyACK(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			var srv *fastSandboxPolicyServer
			var uid string
			var remove func() int
			if version == "v1" {
				srv, _, _ = fastSandboxTestServer(t)
				uid = testUID
				require.Equal(t, http.StatusOK, doAction(t, srv, bindBody(t, uid, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
				remove = func() int { return doVault(t, srv, http.MethodDelete, uid, "", "").Code }
			} else {
				var owner actionhandler.Owner
				srv, owner = writerTestServer(t)
				uid = owner.SandboxUID
				require.Equal(t, http.StatusOK, writerInit(t, srv, owner, true))
				state := writerState(t, srv, owner)
				remove = func() int { return writerMutation(t, srv, owner, http.MethodDelete, state, "") }
			}
			require.Equal(t, http.StatusNotFound, remove(), "without credential-bound admission")

			// Model only the ACK state of an already absent Vault; no receiver
			// process, IPC, or credentials are needed for this HTTP test.
			subj := subject.FromSandboxUID(uid)
			fence := srv.subjFence[subj]
			current := &fastSandboxSubjectSnapshot{}
			prior := &fastSandboxSubjectSnapshot{}
			const epoch = "current-child"
			ack := fastSandboxSubjectACK{fence: fence, controlEpoch: epoch, registration: 1, emptySnapshot: prior}
			drain := &fastSandboxSubjectDrain{
				tlsAdmission:  true,
				fences:        map[subject.Subject]subject.Fencing{subj: fence},
				current:       &fastSandboxSubjectEpoch{ctx: context.Background(), handoff: mitmproxy.SubjectRevisionIPCConfig{ControlGeneration: epoch}},
				snapshots:     map[subject.Subject]*fastSandboxSubjectSnapshot{subj: current},
				registrations: map[subject.Subject]uint64{subj: 1},
				acked:         make(map[subject.Subject]fastSandboxSubjectACK),
			}
			srv.subjectDrain = drain
			require.Equal(t, http.StatusServiceUnavailable, remove(), "missing ACK")
			drain.acked[subj] = ack
			require.Equal(t, http.StatusServiceUnavailable, remove(), "an identical predecessor is insufficient")
			ack.emptySnapshot = current
			drain.acked[subj] = ack
			require.Equal(t, http.StatusNotFound, remove(), "current empty snapshot acknowledged")
		})
	}
}

func TestFastSandboxCredentialBoundVaultWriteACK(t *testing.T) {
	for _, tc := range []struct {
		name       string
		persistent bool
		strict     bool
		rejected   bool
	}{
		{name: "v1-memory"},
		{name: "v1-persistent", persistent: true, rejected: true},
		{name: "v2-writer", strict: true},
		{name: "v2-rejected", strict: true, rejected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s *fastSandboxPolicyServer
			var remove func() int
			uid, runtimeID, attachmentID := testUID, testFenceR, testFenceA
			if tc.strict {
				var owner actionhandler.Owner
				s, owner = writerTestServer(t)
				uid, runtimeID, attachmentID = owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID
				require.Equal(t, 200, writerInit(t, s, owner, true))
				require.Equal(t, 201, writerMutation(t, s, owner, http.MethodPost, writerState(t, s, owner), vaultCredential()))
				state := writerState(t, s, owner)
				remove = func() int { return writerMutation(t, s, owner, http.MethodDelete, state, "") }
			} else {
				s, _, _ = fastSandboxTestServer(t)
				if tc.persistent {
					mutationPersistence(t, s)
				}
				require.Equal(t, 200, doAction(t, s, bindBody(t, uid, testIP, runtimeID, attachmentID, 1, vaultAllowPolicy())).Code)
				require.Equal(t, 201, doVault(t, s, http.MethodPost, uid, vaultCredential(), "").Code)
				remove = func() int { return doVault(t, s, http.MethodDelete, uid, "", "").Code }
			}

			o := subjectTestOwner(t)
			launch, configs := subjectAddonLauncher(t, o)
			_, err := o.launch(context.Background(), mitmproxy.Config{}, launch)
			require.NoError(t, err)
			h := (*configs)[0].SubjectRevisionIPC
			outcome := ""
			if tc.rejected {
				outcome = "revision_rejected"
			}
			fault, proxy := startSnapshotFaultForUID(t, h, uid, outcome, "vault-write")
			proxy.TLSAdmission = true
			client, err := revision.NewSubjectLifecycleClient(proxy.SocketPath, proxy.SessionToken, proxy.ControlGeneration)
			require.NoError(t, err)
			readinessDrain(t, s)
			s.policyCommitMu.Lock()
			s.recordBindingSnapshot(subject.FromSandboxUID(uid), subject.Fencing{RuntimeInstanceID: runtimeID, AttachmentID: attachmentID})
			s.policyCommitMu.Unlock()
			s.publishSubjectClient(client, proxy)
			before := checkMutationInstalled(t, s, h, uid, runtimeID, attachmentID)
			require.EqualValues(t, 1, before.VaultRevision)

			result := make(chan int, 1)
			go func() { result <- remove() }()
			select {
			case <-fault.retryReached:
			case <-time.After(5 * time.Second):
				t.Fatal("receiver did not receive the Vault delete snapshot")
			}
			select {
			case status := <-result:
				t.Fatalf("Vault DELETE returned %d before the receiver confirmed the snapshot", status)
			case <-time.After(50 * time.Millisecond):
			}
			close(fault.retryRelease)
			want := http.StatusNoContent
			if tc.rejected {
				want = http.StatusServiceUnavailable
			}
			select {
			case status := <-result:
				require.Equal(t, want, status)
			case <-time.After(5 * time.Second):
				t.Fatal("Vault delete did not return after the receiver answered")
			}
			if tc.rejected && !tc.strict {
				rec := doVault(t, s, http.MethodGet, uid, "", "")
				require.Equal(t, 200, rec.Code)
				var state relayVaultRevision
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &state))
				require.EqualValues(t, 1, state.Revision)
				subj := subject.FromSandboxUID(uid)
				file, err := s.vaultFiles.storeFor(subj)
				require.NoError(t, err)
				image, err := file.Snapshot()
				require.NoError(t, err)
				require.True(t, image.Exists())
				s.mu.Lock()
				ready := s.subjectSnapshotAcknowledgedLocked(subj, s.subjFence[subj])
				s.mu.Unlock()
				require.True(t, ready, "rejected Prepare retains the installed revision")
			}

			if !tc.rejected {
				s.mu.Lock()
				ack := s.subjectDrain.acked[subject.FromSandboxUID(uid)]
				s.mu.Unlock()
				require.Greater(t, ack.identity.DecisionEpoch, before.DecisionEpoch)
				require.Zero(t, ack.identity.VaultRevision)
			}
		})
	}
}

func TestFastSandboxCredentialBoundVaultStagedPublication(t *testing.T) {
	s, _, _ := fastSandboxTestServer(t)
	mutationPersistence(t, s)
	o := subjectTestOwner(t)
	launch, configs := subjectAddonLauncher(t, o)
	_, err := o.launch(context.Background(), mitmproxy.Config{}, launch)
	require.NoError(t, err)
	h := (*configs)[0].SubjectRevisionIPC
	fault, proxy := startSnapshotFaultForUID(t, h, testUID, "internal_error", "vault-publication")
	proxy.TLSAdmission = true
	client, err := revision.NewSubjectLifecycleClient(proxy.SocketPath, proxy.SessionToken, proxy.ControlGeneration)
	require.NoError(t, err)
	readinessDrain(t, s)
	s.publishSubjectClient(client, proxy)
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	subj := subject.FromSandboxUID(testUID)
	file, err := s.vaultFiles.storeFor(subj)
	require.NoError(t, err)
	exists := func() bool {
		image, err := file.Snapshot()
		require.NoError(t, err)
		return image.Exists()
	}
	wait := func(ch <-chan struct{}) {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("Vault write did not reach IPC boundary")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodPost, constants.VaultRelayPathPrefix+testUID, strings.NewReader(vaultCredential())).WithContext(ctx)
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		s.handleVaultRelay(w, request)
		done <- w.Code
	}()
	wait(fault.retryReached)
	require.Equal(t, 404, doVault(t, s, http.MethodGet, testUID, "", "").Code)
	require.False(t, exists())
	staged, err := filepath.Glob(filepath.Join(s.vaultFiles.dir, policy.AtomicTempPrefix+"*"+policy.AtomicTempSuffix))
	require.NoError(t, err)
	require.Len(t, staged, 1)
	info, err := os.Stat(staged[0])
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	close(fault.retryRelease)
	wait(fault.reached) // receiver committed; the reply is lost and readback is held
	require.Equal(t, 503, doVault(t, s, http.MethodGet, testUID, "", "").Code)
	require.False(t, exists())
	s.mu.Lock()
	ready := s.subjectSnapshotAcknowledgedLocked(subj, s.subjFence[subj])
	s.mu.Unlock()
	require.False(t, ready)
	cancel()
	require.Equal(t, 503, <-done)
	close(fault.release)
	require.Eventually(t, func() bool {
		return doVault(t, s, http.MethodGet, testUID, "", "").Code == 200
	}, 5*time.Second, time.Millisecond*10)
	require.True(t, exists())
	require.NoFileExists(t, staged[0])
	require.EqualValues(t, 1, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA).VaultRevision)
	require.Equal(t, 204, doVault(t, s, http.MethodDelete, testUID, "", "").Code)
	require.False(t, exists())
	require.Equal(t, 404, doVault(t, s, http.MethodDelete, testUID, "", "").Code)
}

func TestFastSandboxCredentialBoundVaultRepairsQuarantinedV1File(t *testing.T) {
	s, _, _ := fastSandboxTestServer(t)
	mutationPersistence(t, s)
	path := filepath.Join(s.vaultFiles.dir, testUID+".json")
	require.NoError(t, os.WriteFile(path, []byte("{corrupt"), 0600))
	h := attachMutationReceiver(t, s)
	s.mu.Lock()
	s.subjectDrain.tlsAdmission = true
	s.mu.Unlock()
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	require.Contains(t, mustStatus(t, s).DegradedVaults, testUID)
	require.NoFileExists(t, path)
	response := doVault(t, s, http.MethodPost, testUID, vaultCredential(), testFenceR)
	require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
	require.EqualValues(t, 1, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA).VaultRevision)
	require.NotContains(t, mustStatus(t, s).DegradedVaults, testUID)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	vault, _, err := credentialvault.DecodeVaultFile(data)
	require.NoError(t, err)
	require.EqualValues(t, 1, vault.Revision)
	require.Equal(t, testFenceR, vault.Incarnation)
}

func TestFastSandboxCredentialBoundVaultRepairsRetainedRevision(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			s, _, _ := fastSandboxTestServer(t)
			mutationPersistence(t, s)
			var body credentialvault.VaultFileBody
			require.NoError(t, json.Unmarshal([]byte(strings.ReplaceAll(vaultCredential(), "api.example.com", "old.example.com")), &body))
			data, err := credentialvault.EncodeVaultFile(testFenceR, testFenceA, 8, body)
			require.NoError(t, err)
			path := filepath.Join(s.vaultFiles.dir, testUID+".json")
			require.NoError(t, os.WriteFile(path, data, 0600))
			h := attachMutationReceiver(t, s)
			s.mu.Lock()
			s.subjectDrain.tlsAdmission = true
			s.mu.Unlock()
			require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
			require.Contains(t, mustStatus(t, s).DegradedVaults, testUID)
			require.Equal(t, 409, doVault(t, s, http.MethodPost, testUID, vaultCredential(), testFenceR).Code)
			put := func(rev string) string {
				return strings.TrimSuffix(vaultPut(rev), "}") + `,"callerSuppliedExpectedRevision":true}`
			}
			require.Equal(t, 412, doVault(t, s, http.MethodPut, testUID, put("7"), testFenceR).Code)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, data, got)
			if method == http.MethodDelete {
				require.Equal(t, 204, doVault(t, s, method, testUID, "", testFenceR).Code)
				require.NoFileExists(t, path)
				require.EqualValues(t, 0, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA).VaultRevision)
			} else {
				result := doVault(t, s, method, testUID, put("8"), testFenceR)
				require.Equal(t, 200, result.Code, result.Body.String())
				require.EqualValues(t, 9, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA).VaultRevision)
				got, err = os.ReadFile(path)
				require.NoError(t, err)
				repaired, _, err := credentialvault.DecodeVaultFile(got)
				require.NoError(t, err)
				require.EqualValues(t, 9, repaired.Revision)
			}
			require.NotContains(t, mustStatus(t, s).DegradedVaults, testUID)
		})
	}
}

type uncertainVaultDelete struct {
	*policy.AtomicPolicyFile
	allowSync bool
}

func (f *uncertainVaultDelete) Delete() (policy.FileMutationState, error) {
	if _, err := f.AtomicPolicyFile.Delete(); err != nil {
		return policy.FileUnknown, err
	}
	return policy.FileUnknown, errors.New("injected directory sync failure")
}

func (f *uncertainVaultDelete) Restore(image *policy.PolicyFileSnapshot) (policy.FileMutationState, error) {
	if !f.allowSync {
		return policy.FileUnknown, errors.New("injected persistent sync failure")
	}
	return f.AtomicPolicyFile.Restore(image)
}

func TestFastSandboxCredentialBoundVaultUncertainPromotion(t *testing.T) {
	for _, allowSync := range []bool{true, false} {
		t.Run(fmt.Sprintf("recover-%t", allowSync), func(t *testing.T) {
			s, _, _ := fastSandboxTestServer(t)
			mutationPersistence(t, s)
			s.vaultFiles.newFile = func(path string) (vaultFileStore, error) {
				file, err := policy.NewAtomicPolicyFile(path)
				return &uncertainVaultDelete{file, allowSync}, err
			}
			readinessDrain(t, s)
			h := readinessReceiver(t, s)
			s.mu.Lock()
			s.subjectDrain.tlsAdmission = true
			s.mu.Unlock()
			require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
			checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
			require.Equal(t, 201, doVault(t, s, http.MethodPost, testUID, vaultCredential(), "").Code)
			result := doVault(t, s, http.MethodDelete, testUID, "", "")
			if allowSync {
				require.Equal(t, 204, result.Code)
				require.Equal(t, 404, doVault(t, s, http.MethodGet, testUID, "", "").Code)
				return
			}
			require.Equal(t, 503, result.Code)
			require.Contains(t, s.subjectLifecycleDegraded(), "vault_promotion_unconfirmed")
			readinessReceiver(t, s)
			require.Equal(t, 503, doVault(t, s, http.MethodGet, testUID, "", "").Code)
			require.Equal(t, 503, doVault(t, s, http.MethodPost, testUID, vaultCredential(), "").Code)
			s.mu.Lock()
			queued := s.subjectDrain.queue.installs[subject.FromSandboxUID(testUID)]
			s.mu.Unlock()
			require.Nil(t, queued)
		})
	}
}

func TestFastSandboxCredentialBoundVaultImportRejectsV2File(t *testing.T) {
	s, _, _ := fastSandboxTestServer(t)
	mutationPersistence(t, s)
	h := attachMutationReceiver(t, s)
	s.mu.Lock()
	s.subjectDrain.tlsAdmission = true
	s.mu.Unlock()
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	subj := subject.FromSandboxUID(testUID)
	s.mu.Lock()
	entry := s.vaults[subj]
	entry.fileMeta.version = credentialvault.VaultFileVersion2
	s.setSubjectVaultEntryLocked(subj, entry)
	s.mu.Unlock()
	source, _ := mutationBundles(t, 7)
	response := doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "VAULT_IMPORT", source))
	require.Equal(t, http.StatusConflict, response.Code)
	require.Contains(t, response.Body.String(), "v2 vault state is read-only")
	file, err := s.vaultFiles.storeFor(subj)
	require.NoError(t, err)
	image, err := file.Snapshot()
	require.NoError(t, err)
	require.False(t, image.Exists())
}

func TestFastSandboxCredentialBoundVaultImportPublication(t *testing.T) {
	for _, rejected := range []bool{true, false} {
		t.Run(fmt.Sprintf("rejected-%t", rejected), func(t *testing.T) {
			s, _, _ := fastSandboxTestServer(t)
			mutationPersistence(t, s)
			subj := subject.FromSandboxUID(testUID)
			require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
			require.Equal(t, 201, doVault(t, s, http.MethodPost, testUID, vaultCredential(), "").Code)
			require.Equal(t, 200, doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "VAULT_EXPORT", filepath.Join(t.TempDir(), "sealed.json"))).Code)
			o := subjectTestOwner(t)
			launch, configs := subjectAddonLauncher(t, o)
			_, err := o.launch(context.Background(), mitmproxy.Config{}, launch)
			require.NoError(t, err)
			h := (*configs)[0].SubjectRevisionIPC
			outcome := ""
			if rejected {
				outcome = "revision_rejected"
			}
			fault, proxy := startSnapshotFaultForUID(t, h, testUID, outcome, "vault-write")
			proxy.TLSAdmission = true
			client, err := revision.NewSubjectLifecycleClient(proxy.SocketPath, proxy.SessionToken, proxy.ControlGeneration)
			require.NoError(t, err)
			readinessDrain(t, s)
			s.policyCommitMu.Lock()
			s.recordBindingSnapshot(subj, s.subjFence[subj])
			s.policyCommitMu.Unlock()
			s.publishSubjectClient(client, proxy)
			checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)

			source, _ := mutationBundles(t, 7)
			file, err := s.vaultFiles.storeFor(subj)
			require.NoError(t, err)
			revisionOnDisk := func() int64 {
				image, err := file.Snapshot()
				require.NoError(t, err)
				vf, _, err := credentialvault.DecodeVaultFile(image.Data())
				require.NoError(t, err)
				return vf.Revision
			}
			result := make(chan int, 1)
			go func() {
				result <- doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "VAULT_IMPORT", source)).Code
			}()
			select {
			case <-fault.retryReached:
			case <-time.After(5 * time.Second):
				t.Fatal("import did not reach receiver prepare")
			}
			require.EqualValues(t, 1, revisionOnDisk())
			require.True(t, s.vaultFiles.isSealed(subj))
			close(fault.retryRelease)
			if rejected {
				require.Equal(t, 503, <-result)
				require.EqualValues(t, 1, revisionOnDisk())
				require.True(t, s.vaultFiles.isSealed(subj))
				return
			}
			require.Equal(t, 200, <-result)
			require.EqualValues(t, 7, revisionOnDisk())
			require.False(t, s.vaultFiles.isSealed(subj))
			require.EqualValues(t, 7, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA).VaultRevision)
			require.Equal(t, 200, doVault(t, s, http.MethodGet, testUID, "", "").Code)
			fence := s.subjFence[subj]
			old, _, err := s.captureSubjectImport(subj, fence)
			require.NoError(t, err)
			s.mu.Lock()
			s.recordSubjectIntentLocked(subj, fence, false)
			s.mu.Unlock()
			wait, status, err := s.stageRegisteredVaultImport(context.Background(), old, fence, credentialvault.VaultFile{Revision: 8}, bundleVaultBody(t))
			require.Nil(t, wait)
			require.Error(t, err)
			require.Equal(t, 503, status)
			require.EqualValues(t, 7, revisionOnDisk())
		})
	}
}

func TestFastSandboxCredentialBoundRepeatedVaultImport(t *testing.T) {
	s, _, _ := fastSandboxTestServer(t)
	mutationPersistence(t, s)
	h := attachMutationReceiver(t, s)
	s.mu.Lock()
	s.subjectDrain.tlsAdmission = true
	s.mu.Unlock()
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	subj := subject.FromSandboxUID(testUID)
	dir := t.TempDir()
	source := filepath.Join(dir, "import.json")
	restore := func(rev int64, body credentialvault.VaultFileBody) int {
		raw, err := credentialvault.EncodeVaultFile("source-r", "source-a", rev, body)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(source, raw, 0600))
		return doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "VAULT_IMPORT", source)).Code
	}
	seal := func() {
		require.Equal(t, 200, doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "VAULT_EXPORT", filepath.Join(dir, "export.json"))).Code)
		require.True(t, s.vaultFiles.isSealed(subj))
	}
	body := func() credentialvault.VaultFileBody {
		b := bundleVaultBody(t)
		b.Credentials = append(b.Credentials,
			credentialvault.Credential{Name: "spare-a", Source: []byte(`{"type":"inline","value":"first"}`)},
			credentialvault.Credential{Name: "spare-b", Source: []byte(`{"type":"inline","value":"second"}`)})
		return b
	}
	require.Equal(t, 200, restore(7, body()))
	id := checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	path, err := s.vaultFiles.pathFor(subj)
	require.NoError(t, err)
	image, err := os.ReadFile(path)
	require.NoError(t, err)
	checkFile := func() {
		current, err := os.ReadFile(path)
		require.NoError(t, err)
		require.True(t, bytes.Equal(image, current), "idempotent imports must preserve the authoritative file")
	}

	seal()
	different := body()
	different.Credentials[1].Source, different.Credentials[2].Source = different.Credentials[2].Source, different.Credentials[1].Source
	require.Equal(t, 409, restore(7, different)) // identical rendered bindings and redaction set
	differentBinding := body()
	differentBinding.Bindings[0].Match.Paths = []string{"/changed"}
	require.Equal(t, 409, restore(7, differentBinding))
	checkFile()
	require.True(t, s.vaultFiles.isSealed(subj))
	require.Equal(t, id, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA))

	equivalent := body()
	equivalent.Credentials[0].Source = []byte(`{ "value": "sekret" }`) // default inline source
	equivalent.Credentials[0], equivalent.Credentials[2] = equivalent.Credentials[2], equivalent.Credentials[0]
	equivalent.Bindings[0].Match.Hosts = []string{"API.EXAMPLE.COM"}
	require.Equal(t, 200, restore(7, equivalent))
	checkFile()
	require.False(t, s.vaultFiles.isSealed(subj))
	require.Equal(t, id, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA))

	seal()
	require.Equal(t, 200, restore(6, different))
	require.True(t, s.vaultFiles.isSealed(subj), "a superseded delivery cannot unseal a newer export")
	checkFile()
	for _, fixture := range []struct {
		name, runtime string
		body          credentialvault.VaultFileBody
	}{
		{"different source", testFenceR, different},
		{"stale fence", "stale", body()},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			raw, err := credentialvault.EncodeVaultFile(fixture.runtime, testFenceA, 7, fixture.body)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, raw, 0600))
			require.Equal(t, 503, restore(7, equivalent))
			require.Equal(t, 503, restore(6, different))
			require.True(t, s.vaultFiles.isSealed(subj))
			require.NoError(t, os.WriteFile(path, image, 0600))
		})
	}
	require.NoError(t, os.Remove(path))
	require.Equal(t, 503, restore(6, different))
	require.NoError(t, os.WriteFile(path, image, 0600))
	s.mu.Lock()
	ack := s.subjectDrain.acked[subj]
	ack.identity.PolicyEpoch++
	s.subjectDrain.acked[subj] = ack
	s.mu.Unlock()
	require.Equal(t, 503, restore(7, equivalent))
	require.Equal(t, 503, restore(6, different))
	require.True(t, s.vaultFiles.isSealed(subj))
	checkFile()
}

func TestFastSandboxCredentialBoundVaultCallerRevision(t *testing.T) {
	for _, mode := range []string{"v1-relay", "v2-writer"} {
		t.Run(mode, func(t *testing.T) {
			var s *fastSandboxPolicyServer
			uid, runtimeID, attachmentID := testUID, testFenceR, testFenceA
			var put func(string) int
			var read func() *httptest.ResponseRecorder
			if mode == "v2-writer" {
				var owner actionhandler.Owner
				s, owner = writerTestServer(t)
				uid, runtimeID, attachmentID = owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID
				require.Equal(t, 200, writerInit(t, s, owner, true))
				require.Equal(t, 201, writerMutation(t, s, owner, http.MethodPost, writerState(t, s, owner), vaultCredential()))
				state := writerState(t, s, owner)
				put = func(body string) int { return writerMutation(t, s, owner, http.MethodPut, state, body) }
				read = func() *httptest.ResponseRecorder {
					return doActionsV2Relay(t, s, "GET", vaultStatePrefix+uid, owner, "")
				}
			} else {
				s, _, _ = fastSandboxTestServer(t)
				require.Equal(t, 200, doAction(t, s, bindBody(t, uid, testIP, runtimeID, attachmentID, 1, vaultAllowPolicy())).Code)
				require.Equal(t, 201, doVault(t, s, http.MethodPost, uid, vaultCredential(), "").Code)
				put = func(body string) int { return doVault(t, s, http.MethodPut, uid, body, "").Code }
				read = func() *httptest.ResponseRecorder { return doVault(t, s, http.MethodGet, uid, "", "") }
			}
			capability := func() bool {
				rec := read()
				require.Equal(t, 200, rec.Code)
				var flags struct {
					Requires *bool `json:"patchRequiresExpectedRevision"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &flags))
				require.NotNil(t, flags.Requires)
				return *flags.Requires
			}
			require.False(t, capability())
			s.startSubjectDrainWithTLSAdmission(true)
			t.Cleanup(func() { s.subjectDrain.cancel(); <-s.subjectDrain.done })
			s.policyCommitMu.Lock()
			s.recordBindingSnapshot(subject.FromSandboxUID(uid), subject.Fencing{RuntimeInstanceID: runtimeID, AttachmentID: attachmentID})
			s.policyCommitMu.Unlock()
			h := readinessReceiver(t, s)
			checkMutationInstalled(t, s, h, uid, runtimeID, attachmentID)
			require.True(t, capability())
			attested := func(body string) string {
				return strings.TrimSuffix(body, "}") + `,"callerSuppliedExpectedRevision":true}`
			}
			require.Equal(t, 400, put(vaultPut("1")))
			require.Equal(t, 400, put(attested(vaultFullBody())))
			require.Equal(t, 412, put(attested(vaultPut("2"))))
			require.Equal(t, 200, put(attested(vaultPut("1"))))
			require.EqualValues(t, 2, checkMutationInstalled(t, s, h, uid, runtimeID, attachmentID).VaultRevision)
			require.Equal(t, 412, put(attested(vaultPut("1"))))
		})
	}
}

func TestFastSandboxCredentialBoundVaultWriteQueue(t *testing.T) {
	s, _, _ := fastSandboxTestServer(t)
	o := subjectTestOwner(t)
	launch, configs := subjectAddonLauncher(t, o)
	_, err := o.launch(context.Background(), mitmproxy.Config{}, launch)
	require.NoError(t, err)
	h := (*configs)[0].SubjectRevisionIPC
	fault, proxy := startSnapshotFaultForUID(t, h, testUID, "", "vault-write")
	proxy.TLSAdmission = true
	client, err := revision.NewSubjectLifecycleClient(proxy.SocketPath, proxy.SessionToken, proxy.ControlGeneration)
	require.NoError(t, err)
	readinessDrain(t, s)
	s.publishSubjectClient(client, proxy)
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)

	firstCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodPost, constants.VaultRelayPathPrefix+testUID, strings.NewReader(vaultCredential())).WithContext(firstCtx)
	first := make(chan int, 1)
	go func() { w := httptest.NewRecorder(); s.handleVaultRelay(w, request); first <- w.Code }()
	select {
	case <-fault.retryReached:
	case <-time.After(5 * time.Second):
		t.Fatal("create did not reach receiver")
	}
	subj := subject.FromSandboxUID(testUID)
	second := make(chan int, 1)
	go func() {
		body := strings.TrimSuffix(vaultPut("1"), "}") + `,"callerSuppliedExpectedRevision":true}`
		second <- doVault(t, s, http.MethodPut, testUID, body, "").Code
	}()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		active := s.subjectDrain.vaultWriters[subj]
		return active != nil && active.next != nil
	}, time.Second, time.Millisecond)
	require.Equal(t, 503, doVault(t, s, http.MethodDelete, testUID, "", "").Code)
	cancel()
	select {
	case code := <-first:
		require.Equal(t, 503, code)
	case <-time.After(time.Second):
		t.Fatal("cancelled caller remained blocked")
	}
	// The receiver still owns the first write; cancellation must not release its slot.
	require.Equal(t, 503, doVault(t, s, http.MethodDelete, testUID, "", "").Code)
	close(fault.retryRelease)
	select {
	case code := <-second:
		require.Equal(t, 200, code)
	case <-time.After(5 * time.Second):
		t.Fatal("queued writer did not finish")
	}
	require.EqualValues(t, 2, checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA).VaultRevision)
	s.mu.Lock()
	remaining := len(s.subjectDrain.vaultWriters)
	s.mu.Unlock()
	require.Zero(t, remaining)
}

func TestFastSandboxCredentialBoundVaultQueueSameFenceReregistration(t *testing.T) {
	s, _, _ := fastSandboxTestServer(t)
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	subj := subject.FromSandboxUID(testUID)
	fence := s.subjFence[subj]
	s.startSubjectDrainWithTLSAdmission(true)
	t.Cleanup(func() { s.subjectDrain.cancel(); <-s.subjectDrain.done })
	readinessReceiver(t, s)
	first, status := s.admitVaultWrite(context.Background(), subj, fence)
	require.Zero(t, status)
	waiting := make(chan int, 1)
	go func() { _, code := s.admitVaultWrite(context.Background(), subj, fence); waiting <- code }()
	require.Eventually(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return first.next != nil }, time.Second, time.Millisecond)
	s.mu.Lock()
	s.recordSubjectIntentLocked(subj, fence, false)
	s.mu.Unlock()
	select {
	case code := <-waiting:
		require.Equal(t, 503, code)
	case <-time.After(time.Second):
		t.Fatal("registration did not revoke queued writer")
	}
	next, status := s.admitVaultWrite(context.Background(), subj, fence)
	require.Zero(t, status)
	s.mu.Lock()
	s.subjectDrain.releaseVaultWrite(first)
	current := s.subjectDrain.ownsVaultWrite(next)
	s.subjectDrain.releaseVaultWrite(next)
	s.mu.Unlock()
	require.True(t, current)
	require.NotEqual(t, first.registration, next.registration)
}

func TestFastSandboxSubjectSnapshotMutationActivation(t *testing.T) {
	s, _, _, _, configs := snapshotDrainHarness(t)
	h := (*configs)[0].SubjectRevisionIPC
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	first := checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	waitReadiness(t, s, testUID, testFenceR, testFenceA)
	// Activation has the same digest, but still passes through the producer.
	frozen := latestSubjectSnapshot(t, s, testUID)
	require.Eventually(t, func() bool {
		transport, err := revision.NewSubjectUnixTransport(h.SocketPath, h.SessionToken, h.ControlGeneration, lifecycleTarget(t, testUID, testFenceR, testFenceA), h.MaxSnapshotBytes)
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		active, err := transport.Readback(ctx)
		return err == nil && active != nil && active.DecisionEpoch > first.DecisionEpoch
	}, 5*time.Second, 10*time.Millisecond)
	requireSnapshotContent(t, frozen, committedMutationSnapshot(t, s, testUID))
}

func TestFastSandboxSubjectSnapshotMutationPolicyAndRemoval(t *testing.T) {
	s, reg, _, _, configs := snapshotDrainHarness(t)
	h := (*configs)[0].SubjectRevisionIPC
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	waitReadiness(t, s, testUID, testFenceR, testFenceA)
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		rec := doPolicy(t, s, method, testUID, policyPutDoc(policyAllowAlt(), 0, false, false), "")
		require.Contains(t, []int{200, 204}, rec.Code)
		checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	}
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 2, nil)).Code)
	removed := checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	require.Zero(t, removed.PolicyEpoch)
	require.Contains(t, string(latestSubjectSnapshot(t, s, testUID).payload), `"state":"active-empty"`)
	state, known := reg.Get(subject.FromSandboxUID(testUID))
	require.True(t, known)
	require.Equal(t, subject.StateDenying, state)
	require.Nil(t, reg.EffectivePolicy(subject.FromSandboxUID(testUID)))
	require.Equal(t, 409, doAction(t, s, hookBody(t, testUID, testFenceR, testFenceA, constants.HookDataPlaneReady)).Code)
}

func TestFastSandboxSubjectSnapshotMutationStrictVaultAndUnknown(t *testing.T) {
	s, owner := writerTestServer(t)
	h := attachMutationReceiver(t, s)
	uid, r, a := owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID
	// Replay SET installs the existing recorded policy before initialization.
	require.Equal(t, 200, doActionsV2(t, s, actionsV2Body(t, actionhandler.OperationSetBinding, owner, vaultAllowPolicy())).Code)
	checkMutationInstalled(t, s, h, uid, r, a)
	before := latestSubjectSnapshot(t, s, uid)
	require.Equal(t, 200, writerInit(t, s, owner, true))
	require.NotSame(t, before, latestSubjectSnapshot(t, s, uid), "fresh empty initialization is a producer")
	checkMutationInstalled(t, s, h, uid, r, a)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		state := writerState(t, s, owner)
		body := vaultCredential()
		if method == http.MethodPut {
			body = vaultPut("1")
		}
		require.Contains(t, []int{200, 201, 204}, writerMutation(t, s, owner, method, state, body))
		active := checkMutationInstalled(t, s, h, uid, r, a)
		if method == http.MethodDelete {
			require.Zero(t, active.VaultRevision, "DEV-13: deleted v2 state keeps revision zero")
		}
	}
	before = latestSubjectSnapshot(t, s, uid)
	require.Equal(t, 200, writerInit(t, s, owner, false))
	require.NotSame(t, before, latestSubjectSnapshot(t, s, uid), "verified deleted initialization is also a producer")
	checkMutationInstalled(t, s, h, uid, r, a)
	require.Equal(t, 201, writerMutation(t, s, owner, http.MethodPost, writerState(t, s, owner), vaultCredential()))
	last := checkMutationInstalled(t, s, h, uid, r, a)
	before = latestSubjectSnapshot(t, s, uid)
	require.NoError(t, os.Remove(filepath.Join(s.policyFiles.dir, uid+".json.owner")))
	rec := doActionsV2Relay(t, s, http.MethodGet, vaultStatePrefix+uid, owner, "")
	require.Equal(t, 412, rec.Code)
	require.Equal(t, []string{"vault_state_unknown"}, s.subjectLifecycleDegraded())
	require.Same(t, before, latestSubjectSnapshot(t, s, uid), "unknown authority cannot replace the last payload with empty")
	require.Equal(t, last, waitSubjectInstalled(t, h, lifecycleTarget(t, uid, r, a), before))
	s.policyCommitMu.Lock()
	s.recordBindingSnapshot(subject.FromSandboxUID(uid), subject.Fencing{RuntimeInstanceID: r, AttachmentID: a})
	s.policyCommitMu.Unlock()
	require.Same(t, before, latestSubjectSnapshot(t, s, uid), "later producers must also preserve the unknown mirror")
	require.True(t, s.actionStatusResponse().Ready)
}

func mutationBundles(t *testing.T, rev int64) (string, string) {
	t.Helper()
	dir := t.TempDir()
	vaultPath, policyPath := filepath.Join(dir, "vault.json"), filepath.Join(dir, "policy.json")
	vault, err := credentialvault.EncodeVaultFile("old-r", "old-a", rev, bundleVaultBody(t))
	require.NoError(t, err)
	pol, err := policy.EncodePolicyFile("old-r", "old-a", rev+10, []byte(policyAllow()))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(vaultPath, vault, 0600))
	require.NoError(t, os.WriteFile(policyPath, pol, 0600))
	return vaultPath, policyPath
}

func TestFastSandboxSubjectSnapshotMutationImports(t *testing.T) {
	for _, when := range []string{"before-set", "before-ready", "after-ready"} {
		t.Run(when, func(t *testing.T) {
			s, _, _ := fastSandboxTestServer(t)
			mutationPersistence(t, s)
			h := attachMutationReceiver(t, s)
			set := func() {
				require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
			}
			ready := func() {
				waitReadiness(t, s, testUID, testFenceR, testFenceA)
			}
			if when != "before-set" {
				set()
				checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
			}
			if when == "after-ready" {
				ready()
			}
			vaultPath, policyPath := mutationBundles(t, 3)
			for _, tc := range []struct{ op, path string }{{"POLICY_IMPORT", policyPath}, {"VAULT_IMPORT", vaultPath}} {
				rec := doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, tc.op, tc.path))
				require.Equal(t, 200, rec.Code, rec.Body.String())
				if when != "before-set" {
					checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
				}
			}
			if when == "before-set" {
				s.mu.Lock()
				require.Empty(t, s.subjectDrain.snapshots)
				require.Empty(t, s.subjectDrain.queue.contents())
				s.mu.Unlock()
				waitSubjectKnown(t, h, lifecycleTarget(t, testUID, testFenceR, testFenceA), false)
				set()
			}
			active := checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
			require.Equal(t, int64(3), active.VaultRevision)
			require.Equal(t, int64(13), active.PolicyEpoch)
			ready()
			checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
			require.Equal(t, "allow", reg_UserEvaluate(s, subject.FromSandboxUID(testUID), "api.example.com"))
		})
	}
}

func TestFastSandboxSubjectSnapshotMutationCoalesce(t *testing.T) {
	s, h, fault := snapshotFaultHarness(t, "", "")
	mutationPersistence(t, s)
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	select {
	case <-fault.reached:
	case <-time.After(5 * time.Second):
		t.Fatal("initial Commit not reached")
	}
	first := latestSubjectSnapshot(t, s, testUID)
	// No SET producer intervenes: every update here must enqueue on its own,
	// and none may wait for the unresolved IPC transaction or acquire its lock.
	require.Equal(t, 201, doVault(t, s, http.MethodPost, testUID, vaultCredential(), "").Code)
	require.Equal(t, 200, doPolicy(t, s, http.MethodPut, testUID, policyPutDoc(policyAllow(), 0, false, false), "").Code)
	vaultPath, policyPath := mutationBundles(t, 5)
	for _, tc := range []struct{ op, path string }{{"VAULT_IMPORT", vaultPath}, {"POLICY_IMPORT", policyPath}} {
		require.Equal(t, 200, doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, tc.op, tc.path)).Code)
	}
	requireReadinessBlocked(t, s, testUID, testFenceR, testFenceA)
	want := committedMutationSnapshot(t, s, testUID)
	require.NotEqual(t, first.payload, want.payload)
	s.mu.Lock()
	queued := s.subjectDrain.queue.contents()
	s.mu.Unlock()
	require.Len(t, queued, 1)
	requireSnapshotContent(t, want, queued[0].snapshot)
	close(fault.release)
	active := checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
	require.Equal(t, int64(2), active.DecisionEpoch)
	fault.mu.Lock()
	defer fault.mu.Unlock()
	var payloads [][]byte
	for _, event := range fault.events {
		if strings.HasSuffix(event.Path, "/prepare") {
			payloads = append(payloads, event.Payload)
		}
	}
	require.Equal(t, [][]byte{first.payload, want.payload}, payloads)
}

type mutationObservation struct {
	Code  int
	Body  string
	Ready bool
	Allow string
}

func exerciseMutationHTTP(t *testing.T, s *fastSandboxPolicyServer, strict, fileMetaMismatch, waitForACK bool) []mutationObservation {
	t.Helper()
	var out []mutationObservation
	observe := func(rec *httptest.ResponseRecorder) {
		out = append(out, mutationObservation{rec.Code, rec.Body.String(), s.actionStatusResponse().Ready, reg_UserEvaluate(s, subject.FromSandboxUID(testUID), "api.example.com")})
	}
	if strict {
		s.SetActionsAPIVersion(actionhandler.APIVersionV2)
		owner := actionsV2Owner(testUID, testFenceR, testFenceA, 1)
		s.instanceID = "fixed-differential-handler"
		observe(doActionsV2(t, s, actionsV2Body(t, actionhandler.OperationSetBinding, owner, vaultAllowPolicy())))
		if waitForACK && s.subjectDrain != nil {
			waitReadiness(t, s, owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID)
		}
		observe(doActionsV2(t, s, actionsV2Body(t, actionhandler.OperationLifecycleHook, owner, nil)))
		init, err := json.Marshal(map[string]any{"contract": strictVaultContract{vaultWriterVersion, "init-a", "lineage-a"}, "mode": "legacy", "fresh": true, "handlerInstanceId": s.instanceID})
		require.NoError(t, err)
		observe(doActionsV2Relay(t, s, "POST", vaultInitializationPrefix+testUID, owner, string(init)))
		for _, method := range []string{"POST", "PUT", "DELETE"} {
			state := writerState(t, s, owner)
			body := vaultCredential()
			if method == "PUT" {
				body = vaultPut("1")
			}
			payload, err := json.Marshal(map[string]any{"expectedState": state.Token, "vault": json.RawMessage(body)})
			require.NoError(t, err)
			observe(doActionsV2Relay(t, s, method, vaultStatePrefix+testUID, owner, string(payload)))
		}
		if !waitForACK && s.subjectDrain != nil {
			// Exercise the injected Prepare rejection before authority loss
			// can discard the pending installation.
			require.Eventually(t, func() bool {
				for _, reason := range s.subjectLifecycleDegraded() {
					if reason == "subject_prepare_rejected" {
						return true
					}
				}
				return false
			}, 5*time.Second, 5*time.Millisecond)
		}
		var before *fastSandboxSubjectSnapshot
		if fileMetaMismatch {
			if s.subjectDrain != nil {
				before = latestSubjectSnapshot(t, s, testUID)
			}
			vf, body, err := s.writerFile(subject.FromSandboxUID(testUID), &strictOwnerRecord{Owner: owner, VaultContract: &strictVaultContract{vaultWriterVersion, "init-a", "lineage-a"}})
			require.NoError(t, err)
			vf.StateRevision++
			payload, err := credentialvault.EncodeVaultFileV2(vf, body)
			require.NoError(t, err)
			fs, err := s.vaultFiles.storeFor(subject.FromSandboxUID(testUID))
			require.NoError(t, err)
			state, err := fs.SaveRaw(payload)
			require.NoError(t, err)
			require.Equal(t, policy.FileCommitted, state)
		} else {
			require.NoError(t, os.Remove(filepath.Join(s.policyFiles.dir, testUID+".json.owner")))
		}
		rec := doActionsV2Relay(t, s, "GET", vaultStatePrefix+testUID, owner, "")
		observe(rec)
		if fileMetaMismatch {
			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			if s.subjectDrain != nil {
				require.Contains(t, s.subjectLifecycleDegraded(), "vault_state_unknown")
				require.Same(t, before, latestSubjectSnapshot(t, s, testUID), "file metadata mismatch must preserve the last mirrored payload")
				s.mu.Lock()
				s.recordSubjectSnapshotLocked(subject.FromSandboxUID(testUID), subject.Fencing{RuntimeInstanceID: testFenceR, AttachmentID: testFenceA})
				s.mu.Unlock()
				require.Same(t, before, latestSubjectSnapshot(t, s, testUID), "later producers must preserve the unknown mirror")
			}
		}
		return out
	}
	observe(doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 1, vaultAllowPolicy())))
	for _, hook := range []string{constants.HookRuntimeReady, constants.HookDataPlaneReady} {
		if waitForACK && s.subjectDrain != nil && hook == constants.HookDataPlaneReady {
			waitReadiness(t, s, testUID, testFenceR, testFenceA)
		}
		observe(doAction(t, s, hookBody(t, testUID, testFenceR, testFenceA, hook)))
	}
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		body := vaultCredential()
		if method == "PUT" {
			body = vaultPut("1")
		}
		observe(doVault(t, s, method, testUID, body, ""))
	}
	for _, method := range []string{"PUT", "DELETE"} {
		observe(doPolicy(t, s, method, testUID, policyPutDoc(policyAllow(), 0, false, false), ""))
	}
	observe(doPolicy(t, s, "PUT", testUID, policyPutDoc(policyAllow(), 0, false, false), ""))
	vaultPath, policyPath := mutationBundles(t, 5)
	for _, tc := range []struct{ op, path string }{{"VAULT_IMPORT", vaultPath}, {"POLICY_IMPORT", policyPath}} {
		observe(doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, tc.op, tc.path)))
	}
	if waitForACK && s.subjectDrain != nil {
		waitReadiness(t, s, testUID, testFenceR, testFenceA)
	}
	observe(doAction(t, s, hookBody(t, testUID, testFenceR, testFenceA, constants.HookDataPlaneReady)))
	observe(doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 2, nil)))
	observe(doAction(t, s, hookBody(t, testUID, testFenceR, testFenceA, constants.HookDataPlaneReady)))
	return out
}

func TestFastSandboxSubjectSnapshotMutationHTTPDifferential(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		strict, fileMetaMismatch bool
	}{{"false", false, false}, {"true", true, false}, {"strict-file-meta-mismatch", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			strict := tc.strict
			var baseline []mutationObservation
			for _, mode := range []string{"disabled", "enabled", "rejected"} {
				s, _, _ := fastSandboxTestServer(t)
				mutationPersistence(t, s)
				if mode == "enabled" {
					attachMutationReceiver(t, s)
				} else if mode == "rejected" {
					h := attachMutationReceiver(t, s)
					_, proxy := startSnapshotFault(t, h, "revision_rejected", "prepare")
					client, err := revision.NewSubjectLifecycleClient(proxy.SocketPath, proxy.SessionToken, proxy.ControlGeneration)
					require.NoError(t, err)
					s.publishSubjectClient(client, proxy)
				}
				observed := exerciseMutationHTTP(t, s, strict, tc.fileMetaMismatch, mode != "rejected")
				if mode == "disabled" {
					baseline = observed
					require.Nil(t, s.subjectDrain)
					raw, err := json.Marshal(observed)
					require.NoError(t, err)
					t.Logf("HTTP-BASELINE %s", raw)
				} else {
					if mode == "rejected" {
						for i := range observed {
							require.Equal(t, "no-policy", observed[i].Allow, "failed installation must never activate policy")
							observed[i].Allow = baseline[i].Allow // only the expected deny-first consequence differs
							gated := (strict && i == 1) || (!strict && (i == 2 || i == 11))
							if gated {
								require.Equal(t, 503, observed[i].Code)
								require.Contains(t, observed[i].Body, "subject snapshot not acknowledged")
								observed[i].Code, observed[i].Body = baseline[i].Code, baseline[i].Body
							}
						}
						require.Eventually(t, func() bool {
							want := []string{"subject_prepare_rejected"}
							if strict {
								want = append(want, "vault_state_unknown")
							}
							return fmt.Sprint(s.subjectLifecycleDegraded()) == fmt.Sprint(want)
						}, 5*time.Second, 5*time.Millisecond)
					}
					require.Equal(t, baseline, observed, "status/body/Ready/hooks and policy evaluation: %s", mode)
					if strict && mode != "rejected" {
						require.Equal(t, []string{"vault_state_unknown"}, s.subjectLifecycleDegraded())
					}
				}
			}
		})
	}
}

// All recovery assertions use the production addon over Unix IPC. The disk
// edit remains a valid v2 file, so the 503 proves the metadata mismatch path.
func mismatchMutationVault(t *testing.T, s *fastSandboxPolicyServer, owner actionhandler.Owner) {
	t.Helper()
	subj := subject.FromSandboxUID(owner.SandboxUID)
	record, err := s.readOwnerRecord(subj)
	require.NoError(t, err)
	vf, body, err := s.writerFile(subj, record)
	require.NoError(t, err)
	vf.StateRevision++
	payload, err := credentialvault.EncodeVaultFileV2(vf, body)
	require.NoError(t, err)
	fs, err := s.vaultFiles.storeFor(subj)
	require.NoError(t, err)
	state, err := fs.SaveRaw(payload)
	require.NoError(t, err)
	require.Equal(t, policy.FileCommitted, state)
	before := latestSubjectSnapshot(t, s, owner.SandboxUID)
	require.Equal(t, 503, doActionsV2Relay(t, s, "GET", vaultStatePrefix+owner.SandboxUID, owner, "").Code)
	require.Contains(t, s.subjectLifecycleDegraded(), "vault_state_unknown")
	require.Same(t, before, latestSubjectSnapshot(t, s, owner.SandboxUID))
}

func TestFastSandboxSubjectSnapshotUnknownBootstrapRecovery(t *testing.T) {
	s, owner := writerTestServer(t)
	attachMutationReceiver(t, s)
	require.Equal(t, 200, writerInit(t, s, owner, true))
	require.Equal(t, 201, writerMutation(t, s, owner, "POST", writerState(t, s, owner), vaultCredential()))
	want := committedMutationSnapshot(t, s, owner.SandboxUID)
	// Recreate the Go server with only durable files, as after egress restart.
	restarted, _, _ := fastSandboxTestServer(t)
	restarted.SetActionsAPIVersion(actionhandler.APIVersionV2)
	restarted.SetPolicyFiles(s.policyFiles)
	restarted.SetVaultFiles(s.vaultFiles)
	h := attachMutationReceiver(t, restarted)
	require.Equal(t, 200, doActionsV2(t, restarted, actionsV2Body(t, actionhandler.OperationSetBinding, owner, vaultAllowPolicy())).Code)
	restarted.mu.Lock()
	bootstrap := restarted.subjectDrain.snapshots[subject.FromSandboxUID(owner.SandboxUID)]
	restarted.mu.Unlock()
	require.Nil(t, bootstrap, "bootstrap unknown must not publish empty")
	// A failed bootstrap verify must not turn its placeholder into a live loss.
	vp := restarted.vaultFiles
	restarted.vaultFiles = &vaultPersistence{dir: vp.dir, newFile: func(string) (vaultFileStore, error) { return nil, errors.New("injected verification failure") }}
	require.Equal(t, 503, writerInit(t, restarted, owner, false))
	restarted.vaultFiles = vp
	require.Equal(t, 200, writerInit(t, restarted, owner, false))
	checkMutationInstalled(t, restarted, h, owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID)
	requireSnapshotContent(t, want, latestSubjectSnapshot(t, restarted, owner.SandboxUID))
	require.NotContains(t, restarted.subjectLifecycleDegraded(), "vault_state_unknown")
}

func TestFastSandboxSubjectSnapshotUnknownVerifiedRecovery(t *testing.T) {
	for _, cause := range []string{"file-meta", "writer-file", "owner", "verify-file", "verify-reload"} {
		t.Run(cause, func(t *testing.T) {
			s, owner := writerTestServer(t)
			h := attachMutationReceiver(t, s)
			require.Equal(t, 200, writerInit(t, s, owner, true))
			require.Equal(t, 201, writerMutation(t, s, owner, "POST", writerState(t, s, owner), vaultCredential()))
			checkMutationInstalled(t, s, h, owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID)
			before := latestSubjectSnapshot(t, s, owner.SandboxUID)
			switch cause {
			case "file-meta":
				mismatchMutationVault(t, s, owner)
			case "owner":
				path := filepath.Join(s.policyFiles.dir, owner.SandboxUID+".json.owner")
				raw, err := os.ReadFile(path)
				require.NoError(t, err)
				require.NoError(t, os.Remove(path))
				require.Equal(t, 412, doActionsV2Relay(t, s, "GET", vaultStatePrefix+owner.SandboxUID, owner, "").Code)
				require.NoError(t, os.WriteFile(path, raw, 0600))
			case "writer-file", "verify-file":
				vp := s.vaultFiles
				s.vaultFiles = &vaultPersistence{dir: vp.dir, newFile: func(string) (vaultFileStore, error) { return nil, errors.New("injected writer file failure") }}
				if cause == "writer-file" {
					require.Equal(t, 503, doActionsV2Relay(t, s, "GET", vaultStatePrefix+owner.SandboxUID, owner, "").Code)
				} else {
					require.Equal(t, 503, writerInit(t, s, owner, false))
				}
				s.vaultFiles = vp
			case "verify-reload":
				// A policy that no longer permits the committed credential rejects
				// Reload, without invalidating the durable Vault file itself.
				require.Equal(t, 200, doActionsV2Relay(t, s, "PUT", constants.ActionsV2PolicyRelayPathPrefix+owner.SandboxUID, owner, policyPutDoc(policyAllowAlt(), 0, false, false)).Code)
				before = latestSubjectSnapshot(t, s, owner.SandboxUID)
				require.Equal(t, 503, writerInit(t, s, owner, false))
				require.Equal(t, 200, doActionsV2Relay(t, s, "PUT", constants.ActionsV2PolicyRelayPathPrefix+owner.SandboxUID, owner, policyPutDoc(*vaultAllowPolicy(), 0, false, false)).Code)
			}
			require.Contains(t, s.subjectLifecycleDegraded(), "vault_state_unknown")
			require.Same(t, before, latestSubjectSnapshot(t, s, owner.SandboxUID))
			require.Equal(t, 200, writerInit(t, s, owner, false))
			checkMutationInstalled(t, s, h, owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID)
			require.NotContains(t, s.subjectLifecycleDegraded(), "vault_state_unknown")
		})
	}
}

func TestFastSandboxSubjectSnapshotUnknownTwoSubjects(t *testing.T) {
	s, a := writerTestServer(t)
	h := attachMutationReceiver(t, s)
	b := actionsV2Owner("b", "runtime-b", "attachment-b", 1)
	require.Equal(t, 200, doActionsV2(t, s, actionsV2Body(t, actionhandler.OperationSetBinding, b, vaultAllowPolicy())).Code)
	for _, owner := range []actionhandler.Owner{a, b} {
		require.Equal(t, 200, writerInit(t, s, owner, true))
		checkMutationInstalled(t, s, h, owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID)
		mismatchMutationVault(t, s, owner)
	}
	require.Equal(t, 200, writerInit(t, s, a, false))
	checkMutationInstalled(t, s, h, a.SandboxUID, a.RuntimeInstanceID, a.AttachmentID)
	require.Contains(t, s.subjectLifecycleDegraded(), "vault_state_unknown", "B is still unknown")
	require.Equal(t, 200, writerInit(t, s, b, false))
	checkMutationInstalled(t, s, h, b.SandboxUID, b.RuntimeInstanceID, b.AttachmentID)
	require.NotContains(t, s.subjectLifecycleDegraded(), "vault_state_unknown")
}

func TestFastSandboxSubjectSnapshotUnknownRemoval(t *testing.T) {
	s, owner := writerTestServer(t)
	h := attachMutationReceiver(t, s)
	require.Equal(t, 200, writerInit(t, s, owner, true))
	checkMutationInstalled(t, s, h, owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID)
	mismatchMutationVault(t, s, owner)
	require.Equal(t, 200, doActionsV2(t, s, actionsV2Body(t, actionhandler.OperationRemoveBinding, owner, nil)).Code)
	waitSubjectKnown(t, h, lifecycleTarget(t, owner.SandboxUID, owner.RuntimeInstanceID, owner.AttachmentID), false)
	s.mu.Lock()
	removed := s.subjectDrain.snapshots[subject.FromSandboxUID(owner.SandboxUID)]
	s.mu.Unlock()
	require.Nil(t, removed)
	require.NotContains(t, s.subjectLifecycleDegraded(), "vault_state_unknown")
}

// Compare committed inputs independently of the mirror's derived digest.
func requireSnapshotContent(t *testing.T, want, got *fastSandboxSubjectSnapshot) {
	t.Helper()
	require.Equal(t, want.payload, got.payload)
	require.Equal(t, want.vaultRevision, got.vaultRevision)
	require.Equal(t, want.policyEpoch, got.policyEpoch)
}
