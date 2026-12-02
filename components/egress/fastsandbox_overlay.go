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
	"math"

	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/fastsandboxnft"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

func buildSubjectDecision(active credentialvault.ActiveSnapshot, public int64, overlay credentialvault.OverlayIdentity, prior *fastSandboxSubjectSnapshot, policyChanged bool) (*fastSandboxSubjectSnapshot, error) {
	epoch := public
	var raw []byte
	var err error
	if overlay.Generation == 0 {
		raw, err = credentialvault.MarshalDecisionSnapshot(active, epoch)
	} else {
		epoch = max(int64(1), public)
		if prior != nil {
			epoch = max(epoch, prior.policyEpoch)
			if policyChanged || prior.overlay != overlay || prior.userPolicyRevision != public {
				if prior.policyEpoch == math.MaxInt64 {
					return nil, errors.New("effective policy epoch exhausted")
				}
				epoch = max(epoch, prior.policyEpoch+1)
			}
		}
		raw, err = credentialvault.MarshalOverlayDecisionSnapshot(active, epoch, public, overlay)
	}
	if err != nil {
		return nil, err
	}
	frozen := freezeSubjectDecision(raw, active, epoch)
	frozen.userPolicyRevision, frozen.overlay = public, overlay
	return frozen, nil
}

type subjectOverlayReload struct {
	id          credentialvault.OverlayIdentity
	deny, allow []policy.EgressRule
	members     map[subject.Subject]*subjectOverlayMember
	committing  bool
	unconfirmed bool
}

type subjectOverlayMember struct {
	subj      subject.Subject
	ticket    *vaultWriteTicket
	fence     subject.Fencing
	effective *policy.NetworkPolicy
	gate      *fastsandboxnft.PolicyCutover
	intent    fastSandboxSubjectIntent
	confirmed bool
	terminal  bool
}

type overlayCutoverDriver interface {
	subjectPolicyCutover
	ReleaseOverlayCutovers(context.Context, map[subject.Subject]*fastsandboxnft.PolicyCutover) error
}

func (s *fastSandboxPolicyServer) applyRegisteredOverlay(deny, allow []policy.EgressRule) error {
	s.overlayMu.Lock()
	defer s.overlayMu.Unlock()
	driver, ok := s.nft.(overlayCutoverDriver)
	if !ok {
		return errors.New("operator policy cutover unavailable")
	}
	digest := policy.AlwaysRulesDigest(deny, allow)
	s.mu.Lock()
	pending := s.overlayTx
	s.mu.Unlock()
	if pending != nil {
		if err := s.advanceOverlay(pending, driver); err != nil {
			return err
		}
	}
	s.mu.Lock()
	published := s.publishedOverlay
	s.mu.Unlock()
	if published.Digest == digest {
		return nil
	}
	if published.Generation == math.MaxInt64 {
		return errors.New("overlay generation exhausted")
	}
	tx := &subjectOverlayReload{id: credentialvault.OverlayIdentity{Generation: published.Generation + 1, Digest: digest}, deny: deny, allow: allow, members: make(map[subject.Subject]*subjectOverlayMember)}
	return s.advanceOverlay(tx, driver)
}

// This method owns a bounded wait; timeout retains every gate and the original
// candidate for the next loader attempt. No receiver wait holds a server lock.
func (s *fastSandboxPolicyServer) advanceOverlay(tx *subjectOverlayReload, driver overlayCutoverDriver) (err error) {
	defer func() {
		if err != nil {
			s.mu.Lock()
			tx.unconfirmed = s.overlayTx == tx
			s.mu.Unlock()
		}
	}()
	if err := s.stageOverlayMembers(tx, driver); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, subjectLifecycleDeadline)
	defer cancel()
	for _, m := range tx.members {
		if m.terminal {
			return errors.New("operator receiver authority is unavailable")
		}
		if m.confirmed {
			continue
		}
		select {
		case ok := <-m.intent.writeACK:
			if !ok {
				s.mu.Lock()
				m.terminal = m.ticket.publication.committing
				s.mu.Unlock()
				m.intent = fastSandboxSubjectIntent{} // a definitive Prepare rejection may retry
				return errors.New("operator policy receiver rejected publication")
			}
			m.confirmed = true
		case <-m.ticket.cancelled:
			return errors.New("operator policy registration changed")
		case <-ctx.Done():
			return errors.New("operator policy receipt pending")
		}
	}
	return s.publishOverlay(tx, driver)
}

// Membership acquisition is serialized with binding lifecycle, ordinary
// writes and child handoff. Existing members retain their pending receipt
// across retries. A child replacement gets new tickets and new receipts.
func (s *fastSandboxPolicyServer) stageOverlayMembers(tx *subjectOverlayReload, driver overlayCutoverDriver) error {
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	s.policyPublishEpoch.RLock()
	defer s.policyPublishEpoch.RUnlock()
	s.mu.Lock()
	d := s.subjectDrain
	initial := s.overlayTx == nil
	if s.policyRecovery.Load() != nil || s.vaultRecoveryActive() || d == nil || d.current == nil || d.current.ctx.Err() != nil || len(d.fences) > fastSandboxRevisionMaxSubjects || len(d.promotionFailures) > 0 || len(s.snapshotExports) > 0 || initial && len(d.vaultWriters) > 0 {
		s.mu.Unlock()
		return errVaultPublicationPending
	}
	for subj, m := range tx.members {
		if !d.ownsVaultWrite(m.ticket) {
			delete(tx.members, subj)
		}
	}
	// Reserve every subject before releasing mu. Rendering may visit every
	// binding in a large fleet and must not hold up receiver acknowledgements.
	type input struct {
		member                  *subjectOverlayMember
		store                   *credentialvault.Store
		user                    *policy.NetworkPolicy
		public                  int64
		prior                   *fastSandboxSubjectSnapshot
		decision                *fastSandboxSubjectSnapshot
		registration, authority uint64
	}
	var inputs []input
	for subj, fence := range d.fences {
		entry := s.policies[subj]
		if s.subjectRebindingLocked(subj) || entry != nil && entry.degraded != "" {
			s.mu.Unlock()
			return errVaultPublicationPending
		}
		if _, found := tx.members[subj]; found {
			continue
		}
		store := s.vaultForLocked(subj, fence)
		if store == nil || !s.subjectVaultAuthoritativeLocked(subj) || d.snapshotFailures[subj] ||
			d.vaultWriters[subj] != nil || initial && !s.subjectSnapshotAcknowledgedLocked(subj, fence) {
			s.mu.Unlock()
			return errVaultPublicationPending
		}
		m := &subjectOverlayMember{subj: subj, fence: fence}
		var public int64
		if entry != nil {
			public = entry.revision
		}
		inputs = append(inputs, input{member: m, store: store, user: s.pendingPolicies[subj], public: public, prior: d.snapshots[subj], registration: d.registrations[subj], authority: d.authorityGenerations[subj]})
	}
	// Fence membership while policyCommitMu and policyPublishEpoch pin
	// lifecycle and child identity. The global barrier also excludes new
	// Vault writes during validation, including for an empty membership.
	s.overlayTx = tx
	s.mu.Unlock()
	for i := range inputs {
		in := &inputs[i]
		in.member.effective = policy.MergeAlwaysOverlay(in.user, tx.deny, tx.allow)
		frozen, err := in.store.FreezeForPolicy(in.member.effective)
		var decision *fastSandboxSubjectSnapshot
		if err == nil {
			decision, err = buildSubjectDecision(frozen.Snapshot(), in.public, tx.id, in.prior, false)
		}
		if err != nil || len(decision.payload) > defaultRevisionMaxSnapshotSize {
			s.mu.Lock()
			if initial {
				s.overlayTx = nil
			}
			s.mu.Unlock()
			return errors.New("operator policy incompatible with published subject inputs")
		}
		in.decision = decision
	}
	s.mu.Lock()
	for _, in := range inputs {
		subj := in.member.subj
		if d.registrations[subj] != in.registration || d.authorityGenerations[subj] != in.authority ||
			d.snapshots[subj] != in.prior || d.vaultWriters[subj] != nil {
			if initial {
				s.overlayTx = nil
			}
			s.mu.Unlock()
			return errVaultPublicationPending
		}
	}
	for _, in := range inputs {
		m := in.member
		m.ticket = d.newVaultWriteTicket(m.subj)
		m.ticket.publication = &vaultPublication{snapshot: in.decision, store: in.store}
		tx.members[m.subj] = m
		// A lookup or connection pinned to the old operator decision must
		// expire even if only part of the subsequent gate setup succeeds.
		d.revokeHTTPOriginsLocked(m.subj)
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(s.ctx, policyApplyTimeout)
	defer cancel()
	for subj, m := range tx.members {
		gate, err := driver.BeginPolicyCutover(ctx, subj)
		if err != nil || m.gate != nil && gate != m.gate {
			return errors.New("operator subject deny gate unconfirmed")
		}
		m.gate = gate
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx.committing = true
	for _, m := range tx.members {
		if !d.ownsVaultWrite(m.ticket) {
			return errors.New("operator registration changed before install")
		}
		if !m.terminal && !m.confirmed && m.intent.writeACK == nil {
			m.intent = d.enqueuePublicationLocked(m.ticket, m.fence, m.ticket.publication)
		}
	}
	return nil
}

func (s *fastSandboxPolicyServer) publishOverlay(tx *subjectOverlayReload, driver overlayCutoverDriver) error {
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	s.policyPublishEpoch.RLock()
	defer s.policyPublishEpoch.RUnlock()
	s.mu.Lock()
	d := s.subjectDrain
	if s.policyRecovery.Load() != nil || s.vaultRecoveryActive() {
		s.mu.Unlock()
		return errVaultPublicationPending
	}
	if len(d.fences) != len(tx.members) {
		s.mu.Unlock()
		return errors.New("operator membership changed before publication")
	}
	gates := make(map[subject.Subject]*fastsandboxnft.PolicyCutover, len(tx.members))
	policies := make(map[subject.Subject]*policy.NetworkPolicy, len(tx.members))
	for subj, m := range tx.members {
		t := m.ticket
		entry := s.policies[subj]
		if s.subjectRebindingLocked(subj) || entry != nil && entry.degraded != "" || !d.ownsVaultWrite(t) || !t.publication.matchesACK(t, m.intent, d.acked[subj]) {
			s.mu.Unlock()
			return errors.New("operator receiver acknowledgement changed")
		}
		policies[subj], gates[subj] = m.effective, m.gate
	}
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(s.ctx, policyApplyTimeout)
	defer cancel()
	if err := s.nft.ApplyAlwaysRulesReload(ctx, alwaysFloorRanges(tx.deny), policies); err != nil {
		return errors.New("operator packet policy unconfirmed")
	}
	s.reg.SetAlwaysRules(tx.deny, tx.allow)
	if err := driver.ReleaseOverlayCutovers(ctx, gates); err != nil {
		return errors.New("operator gate release unconfirmed")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publishedOverlay = tx.id
	for subj, m := range tx.members {
		t := m.ticket
		d.snapshots[subj] = t.publication.snapshot
		d.refreshHTTPOriginsLocked(subj, t.publication.snapshot)
		t.publication = nil
		d.releaseVaultWrite(t)
		d.wakeACKWaitersLocked(subj)
	}
	s.overlayTx = nil
	return nil
}
