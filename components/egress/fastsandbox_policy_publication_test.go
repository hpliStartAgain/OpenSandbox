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
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/fastsandboxnft"
	"github.com/alibaba/opensandbox/egress/pkg/mitmproxy"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/revision"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/stretchr/testify/require"
)

func policyPublicationServer(t *testing.T, outcome string) (*fastSandboxPolicyServer, *fastsandboxnft.Applier, *snapshotFault) {
	t.Helper()
	s, _, _ := fastSandboxTestServer(t)
	mutationPersistence(t, s)
	nft := fastsandboxnft.NewApplier((&policyPortNFTRunner{}).run, fastsandboxnft.Options{SubjectCutover: true, MitmRedirectPort: 18081})
	s.nft = nft
	o := subjectTestOwner(t)
	launch, configs := subjectAddonLauncher(t, o)
	_, err := o.launch(context.Background(), mitmproxy.Config{}, launch)
	require.NoError(t, err)
	h := (*configs)[0].SubjectRevisionIPC
	fault, proxy := startSnapshotFaultForUID(t, h, testUID, outcome, "policy-publication")
	proxy.TLSAdmission = true
	client, err := revision.NewSubjectLifecycleClient(proxy.SocketPath, proxy.SessionToken, proxy.ControlGeneration)
	require.NoError(t, err)
	readinessDrain(t, s)
	s.publishSubjectClient(client, proxy)
	return s, nft, fault
}

func bindPublicationSubject(t *testing.T, s *fastSandboxPolicyServer, uid, ip string, active bool) {
	t.Helper()
	resp := doAction(t, s, bindBody(t, uid, ip, testFenceR, testFenceA, 1, vaultAllowPolicy()))
	require.Equal(t, 200, resp.Code, resp.Body.String())
	if active {
		waitReadiness(t, s, uid, testFenceR, testFenceA)
	}
	subj := subject.FromSandboxUID(uid)
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.subjectSnapshotAcknowledgedLocked(subj, s.subjFence[subj])
	}, 5*time.Second, 5*time.Millisecond)
}

func checkedPolicyFileRevision(t *testing.T, s *fastSandboxPolicyServer, uid string) int64 {
	t.Helper()
	file, err := s.policyFiles.storeFor(subject.FromSandboxUID(uid))
	require.NoError(t, err)
	im, err := file.Snapshot()
	require.NoError(t, err)
	require.True(t, im.Exists())
	doc, _, err := policy.DecodePolicyFile(im.Data())
	require.NoError(t, err)
	return doc.Revision
}

func TestFastSandboxCredentialBoundPolicyStagedPublication(t *testing.T) {
	s, nft, fault := policyPublicationServer(t, "internal_error")
	bindPublicationSubject(t, s, testUID, testIP, true)
	otherUID := "other-policy"
	bindPublicationSubject(t, s, otherUID, "10.0.0.6", true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := policyPutDoc(*vaultAllowPolicy(), 1, false, true)
	req := httptest.NewRequest(http.MethodPut, constants.PolicyRelayPathPrefix+testUID, strings.NewReader(body)).WithContext(ctx)
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { w := httptest.NewRecorder(); s.Handler().ServeHTTP(w, req); result <- w }()
	select {
	case <-fault.retryReached:
	case w := <-result:
		t.Fatalf("policy write ended before Prepare: %d %s", w.Code, w.Body)
	case <-time.After(5 * time.Second):
		t.Fatal("policy did not reach Prepare")
	}
	subj := subject.FromSandboxUID(testUID)
	ip := netip.MustParseAddr(testIP)
	require.NotNil(t, nft.DNSReplyPermit(subj, ip))
	rev, _ := mustPolicyRevision(t, doPolicy(t, s, http.MethodGet, testUID, "", ""))
	require.EqualValues(t, 1, rev)
	require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
	close(fault.retryRelease)
	select {
	case <-fault.reached:
	case w := <-result:
		t.Fatalf("policy write ended before Commit readback: %d %s", w.Code, w.Body)
	case <-time.After(5 * time.Second):
		t.Fatal("policy did not commit")
	}
	require.Nil(t, nft.DNSReplyPermit(subj, ip))
	require.Equal(t, 503, doPolicy(t, s, http.MethodGet, testUID, "", "").Code)
	require.Equal(t, 503, doVault(t, s, http.MethodGet, testUID, "", "").Code)
	require.Equal(t, 503, readinessHook(t, s, testUID, testFenceR, testFenceA).Code)
	require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
	require.ErrorIs(t, s.applyAlwaysOverlay(nil, nil), errVaultPublicationPending)
	other := doPolicy(t, s, http.MethodPut, otherUID, body, "")
	require.Equal(t, 200, other.Code, other.Body.String())

	queued := make(chan int, 1)
	go func() { queued <- doVault(t, s, http.MethodPost, testUID, vaultCredential(), "").Code }()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		w := s.subjectDrain.vaultWriters[subj]
		return w != nil && w.next != nil
	}, time.Second, time.Millisecond)
	require.Equal(t, 503, doPolicy(t, s, http.MethodDelete, testUID, "", "").Code)
	cancel()
	require.Equal(t, 503, (<-result).Code)
	close(fault.release)
	require.Equal(t, 201, <-queued)
	require.NotNil(t, nft.DNSReplyPermit(subj, ip))
	require.EqualValues(t, 2, checkedPolicyFileRevision(t, s, testUID))
	rev, _ = mustPolicyRevision(t, doPolicy(t, s, http.MethodGet, testUID, "", ""))
	require.EqualValues(t, 2, rev)
	require.Equal(t, 409, doPolicy(t, s, http.MethodDelete, testUID, "", "").Code)
	require.Equal(t, 204, doVault(t, s, http.MethodDelete, testUID, "", "").Code)
	resp := doPolicy(t, s, http.MethodDelete, testUID, "", "")
	require.Equal(t, 204, resp.Code, resp.Body.String())
	require.EqualValues(t, 3, checkedPolicyFileRevision(t, s, testUID))
}

func TestFastSandboxCredentialBoundPolicyPrepareRefusal(t *testing.T) {
	s, nft, fault := policyPublicationServer(t, "revision_rejected")
	bindPublicationSubject(t, s, testUID, testIP, true)
	close(fault.retryRelease)
	resp := doPolicy(t, s, http.MethodPut, testUID, policyPutDoc(policyAllowAlt(), 1, false, true), "")
	require.Equal(t, 503, resp.Code, resp.Body.String())
	require.NotNil(t, nft.DNSReplyPermit(subject.FromSandboxUID(testUID), netip.MustParseAddr(testIP)))
	require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
	rev, _ := mustPolicyRevision(t, doPolicy(t, s, http.MethodGet, testUID, "", ""))
	require.EqualValues(t, 1, rev)
	require.Empty(t, s.subjectLifecycleDegraded())
}

func TestFastSandboxCredentialBoundPolicyBeforeReady(t *testing.T) {
	s, nft, fault := policyPublicationServer(t, "internal_error")
	bindPublicationSubject(t, s, testUID, testIP, false)
	close(fault.retryRelease)
	close(fault.release)
	resp := doPolicy(t, s, http.MethodPut, testUID, policyPutDoc(policyAllowAlt(), 1, false, true), "")
	require.Equal(t, 200, resp.Code, resp.Body.String())
	require.Nil(t, nft.DNSReplyPermit(subject.FromSandboxUID(testUID), netip.MustParseAddr(testIP)))
	waitReadiness(t, s, testUID, testFenceR, testFenceA)
	require.NotNil(t, nft.DNSReplyPermit(subject.FromSandboxUID(testUID), netip.MustParseAddr(testIP)))
}

type policyCutoverFault struct {
	*fastsandboxnft.Applier
	failBegin        atomic.Bool
	failApply        atomic.Bool
	resetBeforeApply atomic.Bool
}

func (n *policyCutoverFault) BeginPolicyCutover(ctx context.Context, subj subject.Subject) (*fastsandboxnft.PolicyCutover, error) {
	gate, err := n.Applier.BeginPolicyCutover(ctx, subj)
	if err == nil && n.failBegin.Swap(false) {
		return nil, errors.New("injected lost nft gate receipt")
	}
	return gate, err
}

func (n *policyCutoverFault) ApplyPolicyAtCutover(ctx context.Context, subj subject.Subject, pol *policy.NetworkPolicy, gate *fastsandboxnft.PolicyCutover) error {
	if gate != nil && n.resetBeforeApply.Swap(false) {
		if err := n.Applier.ApplyDenyFirst(ctx, subj, testAttachment().Network); err != nil {
			return err
		}
	}
	if subj == subject.FromSandboxUID(testUID) && n.failApply.Load() {
		return errors.New("injected candidate enforcement failure")
	}
	return n.Applier.ApplyPolicyAtCutover(ctx, subj, pol, gate)
}

func TestFastSandboxCredentialBoundPolicyCutoverFailure(t *testing.T) {
	for _, afterCommit := range []bool{false, true} {
		name := "gate-reply-lost"
		if afterCommit {
			name = "enforcement-after-commit"
		}
		t.Run(name, func(t *testing.T) {
			s, nft, fault := policyPublicationServer(t, "internal_error")
			driver := &policyCutoverFault{Applier: nft}
			s.nft = driver
			bindPublicationSubject(t, s, testUID, testIP, true)
			driver.failApply.Store(afterCommit)
			driver.failBegin.Store(!afterCommit)
			close(fault.retryRelease)
			close(fault.release)
			body := policyPutDoc(policyAllowAlt(), 1, false, true)
			resp := doPolicy(t, s, http.MethodPut, testUID, body, "")
			require.Equal(t, 503, resp.Code, resp.Body.String())
			subj := subject.FromSandboxUID(testUID)
			ip := netip.MustParseAddr(testIP)
			require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
			if !afterCommit {
				require.False(t, driver.failBegin.Load())
				require.NotNil(t, nft.DNSReplyPermit(subj, ip))
				require.Empty(t, s.subjectLifecycleDegraded())
				current, _ := mustPolicyRevision(t, doPolicy(t, s, http.MethodGet, testUID, "", ""))
				require.EqualValues(t, 1, current)
				fault.mu.Lock()
				aborted := false
				for _, ev := range fault.events {
					if ev.Revision.PolicyEpoch != 2 {
						continue
					}
					require.NotEqual(t, "/v2/revisions/commit", ev.Path)
					aborted = aborted || ev.Path == "/v2/revisions/abort"
				}
				fault.mu.Unlock()
				require.True(t, aborted)
				return
			}
			require.Nil(t, nft.DNSReplyPermit(subj, ip))
			require.Contains(t, s.subjectLifecycleDegraded(), "policy_publication_unconfirmed")
			require.Equal(t, 503, doPolicy(t, s, http.MethodGet, testUID, "", "").Code)
			require.Equal(t, 503, doVault(t, s, http.MethodGet, testUID, "", "").Code)
			readinessReceiver(t, s)
			require.Equal(t, 503, readinessHook(t, s, testUID, testFenceR, testFenceA).Code)
			bindPublicationSubject(t, s, "other-policy", "10.0.0.6", true)
			require.Equal(t, 200, doPolicy(t, s, http.MethodPut, "other-policy", body, "").Code)
			require.Equal(t, 200, doAction(t, s, removeBody(t, testUID, testFenceR, testFenceA)).Code)
			require.NotContains(t, s.subjectLifecycleDegraded(), "policy_publication_unconfirmed")
		})
	}
}

func TestFastSandboxCredentialBoundPolicyStaleCutoverApply(t *testing.T) {
	s, nft, fault := policyPublicationServer(t, "internal_error")
	driver := &policyCutoverFault{Applier: nft}
	s.nft = driver
	bindPublicationSubject(t, s, testUID, testIP, true)
	close(fault.retryRelease)
	close(fault.release)
	driver.resetBeforeApply.Store(true)
	w := doPolicy(t, s, http.MethodPut, testUID, policyPutDoc(policyAllowAlt(), 1, false, true), "")
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.False(t, driver.resetBeforeApply.Load())
	subj := subject.FromSandboxUID(testUID)
	require.NotNil(t, nft.ReadyPolicyCutover(subj))
	require.Nil(t, nft.DNSReplyPermit(subj, netip.MustParseAddr(testIP)))
	require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
	require.Contains(t, s.subjectLifecycleDegraded(), "policy_publication_unconfirmed")
}

func TestFastSandboxCredentialBoundPolicyRetiredAuthority(t *testing.T) {
	for _, childReplaced := range []bool{true, false} {
		name := "same-fence-reregistration"
		if childReplaced {
			name = "child-replacement"
		}
		t.Run(name, func(t *testing.T) {
			s, nft, fault := policyPublicationServer(t, "internal_error")
			bindPublicationSubject(t, s, testUID, testIP, true)
			close(fault.retryRelease)
			body := policyPutDoc(policyAllowAlt(), 1, false, true)
			result := make(chan int, 1)
			go func() { result <- doPolicy(t, s, http.MethodPut, testUID, body, "").Code }()
			select {
			case <-fault.reached:
			case <-time.After(5 * time.Second):
				t.Fatal("Commit did not reach receiver")
			}
			if childReplaced {
				readinessReceiver(t, s)
			} else {
				resp := doAction(t, s, bindBody(t, testUID, testIP, testFenceR, testFenceA, 2, vaultAllowPolicy()))
				require.Equal(t, 200, resp.Code, resp.Body.String())
			}
			require.Equal(t, 503, <-result)
			close(fault.release)
			require.Contains(t, s.subjectLifecycleDegraded(), "policy_publication_unconfirmed")
			require.Nil(t, nft.DNSReplyPermit(subject.FromSandboxUID(testUID), netip.MustParseAddr(testIP)))
			require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
			require.Equal(t, 503, doPolicy(t, s, http.MethodGet, testUID, "", "").Code)
			require.Equal(t, 503, readinessHook(t, s, testUID, testFenceR, testFenceA).Code)
			require.Equal(t, 200, doAction(t, s, removeBody(t, testUID, testFenceR, testFenceA)).Code)
		})
	}
}

func TestFastSandboxCredentialBoundPolicyImport(t *testing.T) {
	for _, outcome := range []string{"revision_rejected", "internal_error"} {
		t.Run(outcome, func(t *testing.T) {
			s, nft, fault := policyPublicationServer(t, outcome)
			bindPublicationSubject(t, s, testUID, testIP, true)
			subj := subject.FromSandboxUID(testUID)
			path := filepath.Join(t.TempDir(), "bundle.json")
			export := doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_EXPORT", path))
			require.Equal(t, 200, export.Code, export.Body.String())
			writeBundle := func(rev int64) {
				data, err := policy.EncodePolicyFile("origin", "attachment", rev, []byte(policyAllowAlt()))
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(path, data, 0600))
			}
			writeBundle(2)
			importBody := snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_IMPORT", path)
			result := make(chan int, 1)
			go func() { result <- doAction(t, s, importBody).Code }()
			select {
			case <-fault.retryReached:
			case code := <-result:
				t.Fatalf("Policy import returned %d before Prepare", code)
			case <-time.After(5 * time.Second):
				t.Fatal("Policy import did not reach Prepare")
			}
			require.True(t, s.policyFiles.isSealed(subj))
			require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
			require.Equal(t, 409, doPolicy(t, s, http.MethodGet, testUID, "", "").Code)
			close(fault.retryRelease)
			if outcome == "revision_rejected" {
				require.Equal(t, 503, <-result)
				require.True(t, s.policyFiles.isSealed(subj))
				require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
				return
			}
			select {
			case <-fault.reached:
			case <-time.After(5 * time.Second):
				t.Fatal("Policy import did not reach Commit")
			}
			require.True(t, s.policyFiles.isSealed(subj))
			require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
			require.Nil(t, nft.DNSReplyPermit(subj, netip.MustParseAddr(testIP)))
			require.Equal(t, 503, doPolicy(t, s, http.MethodGet, testUID, "", "").Code)
			close(fault.release)
			require.Equal(t, 200, <-result)
			require.False(t, s.policyFiles.isSealed(subj))
			require.EqualValues(t, 2, checkedPolicyFileRevision(t, s, testUID))
			writeBundle(13)
			resp := doAction(t, s, importBody)
			require.Equal(t, 200, resp.Code, resp.Body.String())
			require.EqualValues(t, 13, checkedPolicyFileRevision(t, s, testUID))
			writeBundle(2)
			require.Equal(t, 200, doAction(t, s, importBody).Code)
			require.EqualValues(t, 13, checkedPolicyFileRevision(t, s, testUID))
		})
	}
}

func TestFastSandboxCredentialBoundPolicyAfterVaultFileReplay(t *testing.T) {
	s, _, fault := policyPublicationServer(t, "internal_error")
	// Restore before SET_BINDING, just as a Fastlet moving a restored
	// registration to a fresh egress process would deliver the bundle.
	source, _ := mutationBundles(t, 7)
	require.Equal(t, 200, doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "VAULT_IMPORT", source)).Code)
	bindPublicationSubject(t, s, testUID, testIP, true)
	close(fault.retryRelease)
	close(fault.release)
	resp := doPolicy(t, s, http.MethodPut, testUID, policyPutDoc(*vaultAllowPolicy(), 1, false, true), "")
	require.Equal(t, 200, resp.Code, resp.Body.String())
	rev, _ := mustPolicyRevision(t, resp)
	require.EqualValues(t, 2, rev)
	require.Equal(t, 200, doVault(t, s, http.MethodGet, testUID, "", "").Code)
}

func TestFastSandboxCredentialBoundPolicyImportRevisionIdentity(t *testing.T) {
	s, nft, _ := policyPublicationServer(t, "internal_error")
	bindPublicationSubject(t, s, testUID, testIP, true)
	subj := subject.FromSandboxUID(testUID)
	source := netip.MustParseAddr(testIP)
	priorPermit := nft.DNSReplyPermit(subj, source)
	require.NotNil(t, priorPermit)
	// Registration and the ready hook each enqueue an installation. Wait
	// for the latter so its asynchronous ACK cannot masquerade as an import.
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.subjectDrain.acked[subj].identity.DecisionEpoch >= 2
	}, time.Second, time.Millisecond)
	s.mu.Lock()
	ack := s.subjectDrain.acked[subj]
	mirror := s.subjectDrain.snapshots[subj]
	s.mu.Unlock()
	path := filepath.Join(t.TempDir(), "bundle.json")
	require.Equal(t, 200, doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_EXPORT", path)).Code)
	importBody := snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_IMPORT", path)
	bundle := func(body string) []byte {
		t.Helper()
		data, err := policy.EncodePolicyFile("origin", "attachment", 1, []byte(body))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0600))
		return data
	}
	file, err := s.policyFiles.storeFor(subj)
	require.NoError(t, err)
	published, err := file.Snapshot()
	require.NoError(t, err)
	unchanged := func() {
		t.Helper()
		s.mu.Lock()
		gotACK, gotMirror := s.subjectDrain.acked[subj], s.subjectDrain.snapshots[subj]
		s.mu.Unlock()
		require.Equal(t, ack, gotACK)
		require.Same(t, mirror, gotMirror)
		require.True(t, priorPermit(func() {}), "same-revision import retired the current DNS permit")
		require.Equal(t, policy.ActionAllow, s.reg.EffectivePolicy(subj).Evaluate("api.example.com"))
	}
	bundle(policyAllowAlt())
	require.Equal(t, 409, doAction(t, s, importBody).Code)
	require.True(t, s.policyFiles.isSealed(subj))
	after, err := file.Snapshot()
	require.NoError(t, err)
	require.Equal(t, published.Data(), after.Data())
	unchanged()

	// JSON member order, omitted default deny and DNS case do not alter
	// the canonical user policy. A damaged authoritative file still bars it.
	bundle(`{"egress":[{"target":"API.EXAMPLE.COM.","action":"allow"}]}`)
	bad, err := policy.EncodePolicyFile(testFenceR, testFenceA, 1, []byte(policyAllowAlt()))
	require.NoError(t, err)
	_, err = file.SaveRaw(bad)
	require.NoError(t, err)
	require.Equal(t, 503, doAction(t, s, importBody).Code)
	require.True(t, s.policyFiles.isSealed(subj))
	_, err = file.Restore(published)
	require.NoError(t, err)
	s.mu.Lock()
	delete(s.subjectDrain.acked, subj)
	s.mu.Unlock()
	require.Equal(t, 503, doAction(t, s, importBody).Code)
	require.True(t, s.policyFiles.isSealed(subj))
	s.mu.Lock()
	s.subjectDrain.acked[subj] = ack
	s.mu.Unlock()

	// A failed unseal remains retryable without a second receiver install.
	newFile := s.policyFiles.newFile
	s.policyFiles.newFile = func(string) (vaultFileStore, error) { return nil, errors.New("test marker unavailable") }
	require.Equal(t, 503, doAction(t, s, importBody).Code)
	require.True(t, s.policyFiles.isSealed(subj))
	s.policyFiles.newFile = newFile
	require.Equal(t, 200, doAction(t, s, importBody).Code)
	require.False(t, s.policyFiles.isSealed(subj))
	require.Equal(t, 200, doAction(t, s, importBody).Code)
	after, err = file.Snapshot()
	require.NoError(t, err)
	require.Equal(t, published.Data(), after.Data())
	unchanged()
}

func TestFastSandboxCredentialBoundPolicyImportBeforeRegistration(t *testing.T) {
	s, _, _ := policyPublicationServer(t, "")
	subj := subject.FromSandboxUID(testUID)
	source := filepath.Join(t.TempDir(), "bundle.json")
	importPolicy := func(revision int64, content, runtime, attachment string) int {
		t.Helper()
		data, err := policy.EncodePolicyFile("source", "source-attachment", revision, []byte(content))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(source, data, 0600))
		return doAction(t, s, snapshotBody(t, testUID, runtime, attachment, "POLICY_IMPORT", source)).Code
	}
	require.Equal(t, http.StatusOK, importPolicy(5, policyAllow(), testFenceR, testFenceA))
	file, err := s.policyFiles.storeFor(subj)
	require.NoError(t, err)
	landed, err := file.Snapshot()
	require.NoError(t, err)
	require.NoError(t, s.policyFiles.seal(subj))

	require.Equal(t, http.StatusConflict, importPolicy(5, policyAllowAlt(), testFenceR, testFenceA))
	require.True(t, s.policyFiles.isSealed(subj))
	require.Equal(t, http.StatusOK, importPolicy(4, policyAllowAlt(), testFenceR, testFenceA))
	require.True(t, s.policyFiles.isSealed(subj))
	current, err := file.Snapshot()
	require.NoError(t, err)
	require.Equal(t, landed.Data(), current.Data())

	equivalent := `{"egress":[{"target":"API.EXAMPLE.COM.","action":"allow"}]}`
	require.Equal(t, http.StatusOK, importPolicy(5, equivalent, testFenceR, testFenceA))
	require.False(t, s.policyFiles.isSealed(subj))
	current, err = file.Snapshot()
	require.NoError(t, err)
	require.Equal(t, landed.Data(), current.Data())

	// The destination identity includes its fence. A transfer may carry
	// a different policy at the same revision into a new incarnation.
	require.Equal(t, http.StatusOK, importPolicy(5, policyAllowAlt(), snapshotResumeR, snapshotResumeA))
	current, err = file.Snapshot()
	require.NoError(t, err)
	record, body, err := policy.DecodePolicyFile(current.Data())
	require.NoError(t, err)
	require.Equal(t, snapshotResumeR, record.Incarnation)
	require.Equal(t, snapshotResumeA, record.AttachmentID)
	require.Contains(t, string(body), "other.example.com")
	_, registered := s.reg.Fence(subj)
	require.False(t, registered)
}

type unconfirmedPolicyUnseal struct{ vaultFileStore }

func (f unconfirmedPolicyUnseal) Restore(image *policy.PolicyFileSnapshot) (policy.FileMutationState, error) {
	state, err := f.vaultFileStore.Restore(image)
	if err != nil {
		return state, err
	}
	return policy.FileUnknown, errors.New("injected unconfirmed marker unlink")
}

func TestFastSandboxCredentialBoundPreRegistrationPolicyUnseal(t *testing.T) {
	s, _, _ := policyPublicationServer(t, "")
	subj := subject.FromSandboxUID(testUID)
	source := filepath.Join(t.TempDir(), "bundle.json")
	importBody := snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_IMPORT", source)
	writeBundle := func(revision int64, body string) {
		t.Helper()
		data, err := policy.EncodePolicyFile("source", "attachment", revision, []byte(body))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(source, data, 0600))
	}

	writeBundle(5, policyAllowAlt())
	require.Equal(t, http.StatusOK, doAction(t, s, importBody).Code)
	require.NoError(t, s.policyFiles.seal(subj))
	marker, err := s.policyFiles.markerFor(subj)
	require.NoError(t, err)
	newFile := s.policyFiles.newFile
	s.policyFiles.newFile = func(path string) (vaultFileStore, error) {
		f, err := newFile(path)
		if err == nil && path == marker {
			return unconfirmedPolicyUnseal{f}, nil
		}
		return f, err
	}

	writeBundle(6, policyAllow())
	require.Equal(t, http.StatusServiceUnavailable, doAction(t, s, importBody).Code)
	require.NoFileExists(t, marker)
	file, err := s.policyFiles.storeFor(subj)
	require.NoError(t, err)
	landed, err := file.Snapshot()
	require.NoError(t, err)
	doc, body, err := policy.DecodePolicyFile(landed.Data())
	require.NoError(t, err)
	require.Equal(t, int64(6), doc.Revision)
	require.Equal(t, testFenceR, doc.Incarnation)
	require.Equal(t, testFenceA, doc.AttachmentID)
	require.JSONEq(t, policyAllow(), string(body))
	require.Equal(t, http.StatusServiceUnavailable, doAction(t, s, importBody).Code)
	writeBundle(6, policyAllowAlt())
	require.Equal(t, http.StatusConflict, doAction(t, s, importBody).Code)

	s.policyFiles.newFile = newFile
	writeBundle(6, `{"egress":[{"target":"API.EXAMPLE.COM.","action":"allow"}]}`)
	require.Equal(t, http.StatusOK, doAction(t, s, importBody).Code)
	after, err := file.Snapshot()
	require.NoError(t, err)
	require.Equal(t, landed.Data(), after.Data())
	require.NoFileExists(t, marker)
}

func TestFastSandboxCredentialBoundPolicyImportRegistrationGap(t *testing.T) {
	s, _, _ := policyPublicationServer(t, "internal_error")
	bindPublicationSubject(t, s, testUID, testIP, true)
	subj := subject.FromSandboxUID(testUID)
	source := filepath.Join(t.TempDir(), "bundle.json")
	require.Equal(t, http.StatusOK, doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_EXPORT", source)).Code)
	file, err := s.policyFiles.storeFor(subj)
	require.NoError(t, err)
	prior, err := file.Snapshot()
	require.NoError(t, err)
	s.mu.Lock()
	registration := s.subjectDrain.registrations[subj]
	delete(s.subjectDrain.registrations, subj)
	s.mu.Unlock()

	importBody := snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_IMPORT", source)
	require.Equal(t, http.StatusServiceUnavailable, doAction(t, s, importBody).Code)
	require.Equal(t, http.StatusConflict, doAction(t, s, snapshotBody(t, testUID, snapshotResumeR, snapshotResumeA, "POLICY_IMPORT", source)).Code)
	require.True(t, s.policyFiles.isSealed(subj))
	after, err := file.Snapshot()
	require.NoError(t, err)
	require.Equal(t, prior.Data(), after.Data())
	s.mu.Lock()
	s.subjectDrain.registrations[subj] = registration
	s.mu.Unlock()
	require.Equal(t, http.StatusOK, doAction(t, s, importBody).Code)
	require.False(t, s.policyFiles.isSealed(subj))
}
