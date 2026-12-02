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
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/fastsandboxnft"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/stretchr/testify/require"
)

func initialOverlay(s *fastSandboxPolicyServer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publishedOverlay = credentialvault.OverlayIdentity{Generation: 1, Digest: policy.AlwaysRulesDigest(nil, nil)}
}

func checkOverlaySnapshot(t *testing.T, s *fastSandboxPolicyServer, uid string, expect credentialvault.OverlayIdentity, user, vault, epoch int64) {
	t.Helper()
	subj := subject.FromSandboxUID(uid)
	s.mu.Lock()
	frozen := s.subjectDrain.snapshots[subj]
	ack := s.subjectDrain.acked[subj]
	s.mu.Unlock()
	require.NotNil(t, frozen)
	var payload struct {
		Version                                                 int
		AlwaysRules                                             credentialvault.OverlayIdentity
		EffectivePolicyEpoch, UserPolicyRevision, VaultRevision int64
	}
	require.NoError(t, json.Unmarshal(frozen.payload, &payload))
	require.Equal(t, 2, payload.Version)
	require.Equal(t, expect, payload.AlwaysRules)
	require.Equal(t, epoch, payload.EffectivePolicyEpoch)
	require.Equal(t, user, payload.UserPolicyRevision)
	require.Equal(t, vault, payload.VaultRevision)
	require.Equal(t, frozen.digest, ack.digest)
	require.Equal(t, epoch, ack.identity.PolicyEpoch)
}

func TestFastSandboxCredentialBoundOverlayPublication(t *testing.T) {
	s, nft, fault := policyPublicationServer(t, "internal_error")
	initialOverlay(s)
	bindPublicationSubject(t, s, testUID, testIP, true)
	const otherUID = "other-overlay"
	const otherIP = "10.0.0.6"
	bindPublicationSubject(t, s, otherUID, otherIP, true)
	require.Equal(t, 201, doVault(t, s, http.MethodPost, testUID, vaultCredential(), "").Code)
	pol, err := policy.ParsePolicy(`{"egress":[{"action":"allow","target":"operator.example"}]}`)
	require.NoError(t, err)
	active := func(uid, ip string) bool {
		return nft.DNSReplyPermit(subject.FromSandboxUID(uid), netip.MustParseAddr(ip)) != nil
	}
	oldID := s.publishedOverlay
	checkOverlaySnapshot(t, s, testUID, oldID, 1, 1, 1)
	result := make(chan error, 1)
	go func() { result <- s.applyAlwaysOverlay(nil, pol.Egress) }()
	select {
	case <-fault.retryReached:
	case err := <-result:
		t.Fatalf("overlay ended before Prepare: %v", err)
	case <-time.After(4 * time.Second):
		t.Fatal("overlay Prepare did not arrive")
	}
	require.False(t, active(testUID, testIP))
	require.False(t, active(otherUID, otherIP))
	require.Equal(t, 503, doAction(t, s, bindBody(t, "new-overlay", "10.0.0.7", testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	require.Equal(t, 503, doVault(t, s, http.MethodDelete, otherUID, "", "").Code)
	require.Equal(t, 503, readinessHook(t, s, otherUID, testFenceR, testFenceA).Code)
	require.Equal(t, 503, doAction(t, s, snapshotBody(t, testUID, testFenceR, testFenceA, "POLICY_EXPORT", filepath.Join(t.TempDir(), "policy.json"))).Code)
	close(fault.retryRelease)
	select {
	case <-fault.reached:
	case <-time.After(4 * time.Second):
		t.Fatal("overlay Commit did not arrive")
	}
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.subjectDrain.acked[subject.FromSandboxUID(otherUID)].identity.PolicyEpoch == 2
	}, time.Second, time.Millisecond)
	require.False(t, active(otherUID, otherIP))
	require.Equal(t, 503, doPolicy(t, s, http.MethodGet, otherUID, "", "").Code)
	require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, otherUID))
	require.Error(t, <-result, "lost readback ends the loader wait")
	require.Contains(t, s.subjectLifecycleDegraded(), "operator_policy_publication_unconfirmed")
	close(fault.release)
	require.NoError(t, s.applyAlwaysOverlay(nil, pol.Egress))
	require.True(t, active(testUID, testIP))
	require.True(t, active(otherUID, otherIP))
	id := s.publishedOverlay
	require.EqualValues(t, 2, id.Generation)
	require.Equal(t, policy.AlwaysRulesDigest(nil, pol.Egress), id.Digest)
	checkOverlaySnapshot(t, s, testUID, id, 1, 1, 2)
	checkOverlaySnapshot(t, s, otherUID, id, 1, 0, 2)
	require.EqualValues(t, 1, checkedPolicyFileRevision(t, s, testUID))
	require.NoError(t, s.applyAlwaysOverlay(nil, pol.Egress))
	require.Equal(t, id, s.publishedOverlay)
	require.NotContains(t, s.subjectLifecycleDegraded(), "operator_policy_publication_unconfirmed")
	denied, err := policy.ParsePolicy(`{"egress":[{"action":"deny","target":"api.example.com"}]}`)
	require.NoError(t, err)
	require.Error(t, s.applyAlwaysOverlay(denied.Egress, nil))
	require.Equal(t, id, s.publishedOverlay)
	require.True(t, active(testUID, testIP))
	resp := doPolicy(t, s, http.MethodPut, testUID, policyPutDoc(*vaultAllowPolicy(), 1, false, true), "")
	require.Equal(t, 200, resp.Code, resp.Body.String())
	checkOverlaySnapshot(t, s, testUID, id, 2, 1, 3)
}

type overlayFailRelease struct {
	*fastsandboxnft.Applier
	fail atomic.Bool
}

func (n *overlayFailRelease) ReleaseOverlayCutovers(ctx context.Context, gates map[subject.Subject]*fastsandboxnft.PolicyCutover) error {
	if n.fail.Swap(false) {
		return errors.New("injected missing release confirmation")
	}
	return n.Applier.ReleaseOverlayCutovers(ctx, gates)
}

func TestFastSandboxCredentialBoundOverlayReconstruct(t *testing.T) {
	s, nft, wire := policyPublicationServer(t, "internal_error")
	initialOverlay(s)
	driver := &overlayFailRelease{Applier: nft}
	s.nft = driver
	close(wire.retryRelease)
	close(wire.release)
	bindPublicationSubject(t, s, testUID, testIP, true)
	bindPublicationSubject(t, s, "retiring-overlay", "10.0.0.6", true)
	driver.fail.Store(true)
	pol, err := policy.ParsePolicy(`{"egress":[{"action":"allow","target":"operator.example"}]}`)
	require.NoError(t, err)
	require.Error(t, s.applyAlwaysOverlay(nil, pol.Egress))
	require.Nil(t, nft.DNSReplyPermit(subject.FromSandboxUID(testUID), netip.MustParseAddr(testIP)))
	require.Equal(t, 503, doVault(t, s, http.MethodGet, testUID, "", "").Code)
	require.Equal(t, 200, doAction(t, s, removeBody(t, "retiring-overlay", testFenceR, testFenceA)).Code)
	readinessReceiver(t, s)
	require.NoError(t, s.applyAlwaysOverlay(nil, pol.Egress))
	checkOverlaySnapshot(t, s, testUID, s.publishedOverlay, 1, 0, 2)
	require.NotNil(t, nft.DNSReplyPermit(subject.FromSandboxUID(testUID), netip.MustParseAddr(testIP)))
}

type unreadableOverlayLoader struct {
	stubAlwaysLoader
}

func (*unreadableOverlayLoader) RefreshIfDueWithApply(time.Time, func([]policy.EgressRule, []policy.EgressRule) error) ([]policy.EgressRule, []policy.EgressRule, bool, error) {
	return nil, nil, false, errors.New("operator file unreadable")
}

func TestFastSandboxCredentialBoundOverlayLoaderRestoresPreviousConfig(t *testing.T) {
	s, nft, wire := policyPublicationServer(t, "internal_error")
	initialOverlay(s)
	close(wire.retryRelease)
	close(wire.release)
	bindPublicationSubject(t, s, testUID, testIP, true)
	bindPublicationSubject(t, s, "not-ready", "10.0.0.6", false)
	unchanged := &stubAlwaysLoader{}
	rule, err := policy.ParseValidatedEgressRule("allow", "operator.example")
	require.NoError(t, err)
	unchanged.candidateAllow = []policy.EgressRule{rule}
	s.SetAlwaysRuleLoader(unchanged)
	driver := &overlayFailRelease{Applier: nft}
	s.nft = driver
	driver.fail.Store(true)
	_, err = s.reloadAlwaysRules()
	require.Error(t, err)
	// A later invalid file cannot abandon an already committed receiver cut.
	s.SetAlwaysRuleLoader(&unreadableOverlayLoader{})
	_, err = s.reloadAlwaysRules()
	require.EqualError(t, err, "operator file unreadable")
	require.Nil(t, s.overlayTx)
	require.EqualValues(t, 2, s.publishedOverlay.Generation)
	// The old file may be restored with its original metadata. Reconcile it
	// even when the loader reports that its own published inputs are unchanged.
	unchanged.candidateAllow = nil
	s.SetAlwaysRuleLoader(unchanged)
	changed, err := s.reloadAlwaysRules()
	require.NoError(t, err)
	require.True(t, changed)
	require.EqualValues(t, 3, s.publishedOverlay.Generation)
	require.Equal(t, policy.AlwaysRulesDigest(nil, nil), s.publishedOverlay.Digest)
	checkOverlaySnapshot(t, s, testUID, s.publishedOverlay, 1, 0, 3)
	denying := subject.FromSandboxUID("not-ready")
	require.Nil(t, nft.DNSReplyPermit(denying, netip.MustParseAddr("10.0.0.6")))
	waitReadiness(t, s, "not-ready", testFenceR, testFenceA)
	require.NotNil(t, nft.DNSReplyPermit(denying, netip.MustParseAddr("10.0.0.6")))
}

func TestFastSandboxCredentialBoundOverlayRecoveryGate(t *testing.T) {
	s, nft, wire := policyPublicationServer(t, "internal_error")
	initialOverlay(s)
	bindPublicationSubject(t, s, testUID, testIP, true)
	subj := subject.FromSandboxUID(testUID)
	ip := netip.MustParseAddr(testIP)
	prior := s.publishedOverlay
	rule, err := policy.ParseValidatedEgressRule("allow", "operator.example")
	require.NoError(t, err)
	rules := []policy.EgressRule{rule}
	s.policyRecovery.Store(&policyRecoveryState{reason: "test restore unconfirmed"})
	require.Error(t, s.applyAlwaysOverlay(nil, rules))
	require.Nil(t, s.overlayTx)
	require.Equal(t, prior, s.publishedOverlay)
	require.NotNil(t, nft.DNSReplyPermit(subj, ip))
	// Reset the fixture latch before admitting a separate transaction.
	s.policyRecovery.Store(nil)
	done := make(chan error, 1)
	go func() { done <- s.applyAlwaysOverlay(nil, rules) }()
	select {
	case <-wire.retryReached:
	case err := <-done:
		t.Fatalf("overlay stopped before receipt: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("overlay did not reach Prepare")
	}
	s.vaultRecovery.Store(&vaultRecoveryState{reason: "test state uncertain"})
	close(wire.retryRelease)
	close(wire.release)
	require.Error(t, <-done)
	require.Equal(t, prior, s.publishedOverlay)
	require.NotNil(t, s.overlayTx)
	require.Nil(t, nft.DNSReplyPermit(subj, ip))
	require.Equal(t, 503, readinessHook(t, s, testUID, testFenceR, testFenceA).Code)
}
