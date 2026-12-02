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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/fastsandboxnft"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

type subjectPolicyCutover interface {
	ApplyPolicyAtCutover(context.Context, subject.Subject, *policy.NetworkPolicy, *fastsandboxnft.PolicyCutover) error
	BeginPolicyCutover(context.Context, subject.Subject) (*fastsandboxnft.PolicyCutover, error)
	EndPolicyCutover(context.Context, *fastsandboxnft.PolicyCutover) error
	HoldPolicyCutoverForReady(*fastsandboxnft.PolicyCutover) error
}

type registeredPolicyMutation struct {
	user, effective *policy.NetworkPolicy
	publicRevision  int64
	vault           *credentialvault.PolicySnapshot
	previous        fastSandboxSubjectACK
	active          bool
	unseal          bool
	enforcement     subjectPolicyCutover
	gate            *fastsandboxnft.PolicyCutover
	gateAttempted   bool
	rejected        bool
}

func (s *fastSandboxPolicyServer) policyPublicationUnreadableLocked(subj subject.Subject) bool {
	p := s.vaultPublicationLocked(subj)
	return s.overlayTx != nil && s.overlayTx.committing || p != nil && p.policy != nil && p.committing || s.subjectDrain != nil && s.subjectDrain.promotionFailures[subj] != ""
}

type stagedPolicyWrite struct {
	result <-chan bool
	raw    json.RawMessage
}

func (p *stagedPolicyWrite) confirmed(ctx context.Context) bool {
	wait, cancel := context.WithTimeout(ctx, subjectLifecycleDeadline)
	defer cancel()
	select {
	case installed := <-p.result:
		return installed
	case <-wait.Done():
		return false
	}
}

// The caller holds policyCommitMu. Filesystem staging and candidate
// serialization do not need the server-wide state mutex.
func (s *fastSandboxPolicyServer) stagePolicyPublication(t *vaultWriteTicket, fence subject.Fencing, user *policy.NetworkPolicy, newRev int64, unseal bool) (*stagedPolicyWrite, int, error) {
	if newRev <= 0 {
		return nil, http.StatusServiceUnavailable, errors.New("policy revision exhausted")
	}
	enforcement, ok := s.nft.(subjectPolicyCutover)
	if !ok || s.policyFiles == nil {
		return nil, http.StatusServiceUnavailable, errors.New("subject policy cutover unavailable")
	}
	state, err := s.policyCommitTarget(t.subj, fence)
	if err != nil {
		return nil, http.StatusServiceUnavailable, errors.New("policy registration unavailable")
	}
	m := &registeredPolicyMutation{user: user, effective: s.reg.EffectiveOf(user), active: state == subject.StateActive, enforcement: enforcement, unseal: unseal, publicRevision: newRev}
	s.mu.Lock()
	d := s.subjectDrain
	if !d.ownsVaultWrite(t) || !s.subjectSnapshotAcknowledgedLocked(t.subj, fence) {
		s.mu.Unlock()
		return nil, http.StatusServiceUnavailable, errors.New("published subject inputs unavailable")
	}
	m.previous = d.acked[t.subj]
	oldPolicy := s.pendingPolicies[t.subj]
	var oldRevision int64
	if entry := s.policies[t.subj]; entry != nil {
		oldRevision = entry.revision
	}
	store := s.vaultForLocked(t.subj, fence)
	prior, overlay := d.snapshots[t.subj], s.publishedOverlay
	s.mu.Unlock()
	if store == nil {
		return nil, http.StatusServiceUnavailable, errors.New("published Vault unavailable")
	}
	m.vault, err = store.FreezeForPolicy(m.effective)
	if err != nil {
		if errors.Is(err, credentialvault.ErrInvalidCandidate) {
			return nil, http.StatusConflict, errors.New("candidate policy does not authorize the published Vault")
		}
		return nil, http.StatusServiceUnavailable, errors.New("published Vault snapshot unavailable")
	}
	active := m.vault.Snapshot()
	decision, err := buildSubjectDecision(active, newRev, overlay, prior, true)
	if err != nil || len(decision.payload) > defaultRevisionMaxSnapshotSize {
		return nil, http.StatusBadRequest, errors.New("invalid policy decision snapshot")
	}
	p := &vaultPublication{policy: m, store: store, snapshot: decision}
	raw, err := json.Marshal(user)
	if err != nil {
		return nil, http.StatusInternalServerError, errors.New("policy serialization failed")
	}
	p.payload, err = policy.EncodePolicyFile(fence.RuntimeInstanceID, fence.AttachmentID, newRev, raw)
	if err != nil {
		return nil, http.StatusInternalServerError, errors.New("policy encoding failed")
	}
	var before *policy.PolicyFileSnapshot
	p.file, before, err = s.publishedPolicyFile(t.subj, fence, oldRevision, oldPolicy)
	if err != nil {
		return nil, http.StatusServiceUnavailable, err
	}
	p.beforeExists = before.Exists()
	if p.beforeExists {
		p.beforeDigest = sha256.Sum256(before.Data())
	}
	stage, ok := p.file.(interface {
		StageRaw([]byte) (policy.StagedFile, error)
	})
	if !ok {
		return nil, http.StatusServiceUnavailable, errors.New("policy storage lacks staged publication")
	}
	p.staged, err = stage.StageRaw(p.payload)
	if err != nil {
		return nil, http.StatusInternalServerError, errors.New("policy staging failed")
	}
	s.mu.Lock()
	if !d.ownsVaultWrite(t) || !s.subjectSnapshotAcknowledgedLocked(t.subj, fence) || d.acked[t.subj].digest != m.previous.digest {
		s.mu.Unlock()
		p.staged.Discard()
		return nil, http.StatusServiceUnavailable, errors.New("policy registration changed during staging")
	}
	intent := d.enqueuePublicationLocked(t, fence, p)
	s.mu.Unlock()
	result := make(chan bool, 1)
	go s.finishPolicyPublication(t, p, intent, result)
	return &stagedPolicyWrite{result: result, raw: raw}, 0, nil
}

func (s *fastSandboxPolicyServer) publishedPolicyFile(subj subject.Subject, fence subject.Fencing, revision int64, user *policy.NetworkPolicy) (vaultFileStore, *policy.PolicyFileSnapshot, error) {
	file, err := s.policyFiles.storeFor(subj)
	if err != nil {
		return nil, nil, errors.New("published policy file unavailable")
	}
	before, err := file.Snapshot()
	if err != nil {
		return nil, nil, errors.New("published policy file unavailable")
	}
	if before.Exists() {
		data := before.Data()
		beforeRecord, body, err := policy.DecodePolicyFile(data)
		if err != nil || beforeRecord.Revision != revision || beforeRecord.Incarnation != fence.RuntimeInstanceID || beforeRecord.AttachmentID != fence.AttachmentID {
			return nil, nil, errors.New("published policy file does not match its registration and revision")
		}
		previous, err := policy.ParsePolicy(string(body))
		want, marshalErr := json.Marshal(user)
		got, encodeErr := json.Marshal(previous)
		if err != nil || marshalErr != nil || encodeErr != nil || !bytes.Equal(got, want) {
			return nil, nil, errors.New("published policy file differs from memory")
		}
	} else if revision != 0 {
		return nil, nil, errors.New("published policy file is missing")
	}
	return file, before, nil
}

// Called after the exact Prepare response and before the coordinator may send
// Commit. A gate failure takes the coordinator's confirmed-Abort path.
func (s *fastSandboxPolicyServer) preparePolicyCutover(ctx context.Context, t *vaultWriteTicket) error {
	s.mu.Lock()
	if !s.subjectDrain.ownsVaultWrite(t) || t.publication == nil {
		s.mu.Unlock()
		return errors.New("subject registration changed")
	}
	m := t.publication.policy
	s.mu.Unlock()
	if m == nil {
		return nil
	}
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	s.mu.Lock()
	if !s.subjectDrain.ownsVaultWrite(t) || !s.subjectSnapshotAcknowledgedLocked(t.subj, m.previous.fence) || s.subjectDrain.acked[t.subj].digest != m.previous.digest {
		s.mu.Unlock()
		return errors.New("subject publication changed")
	}
	// A readiness replay may have installed identical published inputs at
	// a newer decision epoch before this Prepare. Pin its exact receipt for
	// the confirmed-Abort path.
	m.previous = s.subjectDrain.acked[t.subj]
	m.gateAttempted = true
	s.mu.Unlock()
	gate, err := m.enforcement.BeginPolicyCutover(ctx, t.subj)
	s.mu.Lock()
	m.gate = gate
	s.mu.Unlock()
	return err
}

func (s *fastSandboxPolicyServer) finishPolicyPublication(t *vaultWriteTicket, p *vaultPublication, intent fastSandboxSubjectIntent, result chan<- bool) {
	defer p.staged.Discard()
	success := false
	defer func() { result <- success }()
	var installed bool
	select {
	case installed = <-intent.writeACK:
	case <-t.cancelled:
		return
	case <-t.epoch.ctx.Done():
		return
	case <-s.subjectDrain.done:
		return
	}
	for attempt := 0; ; attempt++ {
		done, ok := s.settlePolicyPublication(t, p, intent, installed, attempt)
		if done {
			success = ok
			return
		}
		timer := time.NewTimer(time.Duration(attempt+1) * subjectLifecycleRetryDelay)
		select {
		case <-timer.C:
		case <-t.cancelled:
			timer.Stop()
			return
		case <-t.epoch.ctx.Done():
			timer.Stop()
			return
		}
	}
}

// This local commit interval excludes other file writers, action changes and
// replacement of the IPC child. No mutex here is held across receiver I/O.
func (s *fastSandboxPolicyServer) settlePolicyPublication(t *vaultWriteTicket, p *vaultPublication, intent fastSandboxSubjectIntent, installed bool, attempt int) (done, success bool) {
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	s.policyPublishEpoch.RLock()
	defer s.policyPublishEpoch.RUnlock()
	s.mu.Lock()
	d := s.subjectDrain
	if !d.ownsVaultWrite(t) {
		s.mu.Unlock()
		return true, false
	}
	m := p.policy
	exact := installed && p.matchesACK(t, intent, d.acked[t.subj])
	refused := !p.committing && m.rejected && d.acked[t.subj] == m.previous
	untouched := !p.committing && !m.gateAttempted
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(s.ctx, policyApplyTimeout)
	defer cancel()
	var err error
	switch {
	case exact:
		err = s.publishInstalledPolicy(ctx, t, p, intent, attempt)
	case untouched:
	case refused:
		// A failed kernel call can have committed. Reassert closure before
		// reopening the unmodified previous policy on this exact authority.
		if m.gate == nil {
			m.gate, err = m.enforcement.BeginPolicyCutover(ctx, t.subj)
		}
		if err == nil {
			err = m.open(ctx)
		}
	default:
		err = errors.New("policy receiver outcome unconfirmed")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !d.ownsVaultWrite(t) {
		return true, false
	}
	if err != nil {
		d.markPublicationFailureLocked(t.subj, "policy_publication_unconfirmed")
		if (exact || refused) && attempt < 2 {
			return false, false
		}
		d.suspendVaultLocked(t.subj, intent.fence)
		return true, false
	}
	if exact {
		d.snapshots[t.subj] = p.snapshot
		d.refreshHTTPOriginsLocked(t.subj, p.snapshot)
		s.pendingPolicies[t.subj] = m.user
		s.policies[t.subj] = &policyEntry{fence: intent.fence, revision: m.publicRevision}
	}
	delete(d.promotionFailures, t.subj)
	t.publication = nil
	d.releaseVaultWrite(t)
	d.wakeACKWaitersLocked(t.subj)
	return true, exact
}

func (m *registeredPolicyMutation) open(ctx context.Context) error {
	if m.active {
		return m.enforcement.EndPolicyCutover(ctx, m.gate)
	}
	return m.enforcement.HoldPolicyCutoverForReady(m.gate)
}

// Install packet policy under the closed gate. The effective policy and
// private Vault mutation identity were frozen under the writer barrier.
func (s *fastSandboxPolicyServer) publishInstalledPolicy(ctx context.Context, t *vaultWriteTicket, p *vaultPublication, intent fastSandboxSubjectIntent, attempt int) error {
	m := p.policy
	state, err := s.policyCommitTarget(t.subj, intent.fence)
	if err != nil || (state == subject.StateActive) != m.active {
		return errors.New("policy activation state changed")
	}
	if err := p.store.ValidatePolicySnapshot(m.vault); err != nil {
		return err
	}
	if m.active {
		if err := m.enforcement.ApplyPolicyAtCutover(ctx, t.subj, m.effective, m.gate); err != nil {
			return err
		}
	}
	if err := p.persist(attempt); err != nil {
		return err
	}
	if m.unseal {
		path, err := s.policyFiles.markerFor(t.subj)
		if err != nil {
			return err
		}
		file, err := s.policyFiles.newFile(path)
		if err != nil {
			return err
		}
		if err := restoreVaultFile(file, policy.NewFileSnapshot(path, nil, false)); err != nil {
			return err
		}
	}
	if m.active {
		if err := s.reg.ApplyPolicy(t.subj, m.user); err != nil {
			return err
		}
	}
	return m.open(ctx)
}
