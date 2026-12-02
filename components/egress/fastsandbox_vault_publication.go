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
	"errors"
	"net/http"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

type vaultPublication struct {
	policy       *registeredPolicyMutation // set for Policy writes sharing this registration's writer
	store        *credentialvault.Store
	candidate    *credentialvault.MutationCandidate
	snapshot     *fastSandboxSubjectSnapshot
	file         vaultFileStore
	staged       policy.StagedFile
	payload      []byte
	beforeDigest [sha256.Size]byte
	beforeExists bool
	committing   bool                  // guarded by s.mu, set before the first receiver Commit
	receipt      fastSandboxSubjectACK // exact installed identity, including the wire decision epoch
}

type vaultPublicationResult struct {
	state credentialvault.State
	ok    bool
}

func (s *fastSandboxPolicyServer) vaultPublicationLocked(subj subject.Subject) *vaultPublication {
	if d := s.subjectDrain; d != nil {
		if t := d.vaultWriters[subj]; t != nil {
			return t.publication
		}
	}
	return nil
}

func (s *fastSandboxPolicyServer) vaultPublicationBusyLocked(subj subject.Subject) bool {
	d := s.subjectDrain
	return s.overlayTx != nil || d != nil && (d.promotionFailures[subj] != "" || s.vaultPublicationLocked(subj) != nil)
}

func (s *fastSandboxPolicyServer) vaultPublicationUnreadableLocked(subj subject.Subject) bool {
	p := s.vaultPublicationLocked(subj)
	return s.overlayTx != nil && s.overlayTx.committing || p != nil && p.committing || s.subjectDrain != nil && s.subjectDrain.promotionFailures[subj] != ""
}

func (s *fastSandboxPolicyServer) hasVaultPublicationLocked() bool {
	d := s.subjectDrain
	if d == nil {
		return false
	}
	if len(d.promotionFailures) != 0 {
		return true
	}
	for _, t := range d.vaultWriters {
		if t.publication != nil {
			return true
		}
	}
	return false
}

func (s *fastSandboxPolicyServer) stageVaultPublicationLocked(ctx context.Context, t *vaultWriteTicket, fence subject.Fencing, store *credentialvault.Store, candidate *credentialvault.MutationCandidate, action string) (<-chan vaultPublicationResult, int, error) {
	d := s.subjectDrain
	if s.snapshotExportingLocked(t.subj) {
		return nil, http.StatusServiceUnavailable, errSubjectExportInProgress
	}
	entry := s.vaults[t.subj]
	// A complete v1 mutation can replace a quarantined or rejected v1
	// file. The admitted candidate still needs its own exact receiver ACK.
	repair := entry.degraded != "" && entry.fence.Matches(fence) && !entry.vaultStateUnknown &&
		!entry.vaultStateProtected && d.promotionFailures[t.subj] == "" && s.vaultFiles != nil
	published := d.snapshots[t.subj]
	if d.snapshotFailures[t.subj] || (!repair && (published == nil || !s.subjectVaultAuthoritativeLocked(t.subj))) ||
		(published == nil && len(d.snapshots) >= fastSandboxRevisionMaxSubjects) {
		return nil, http.StatusServiceUnavailable, errors.New("published Vault inputs unavailable")
	}
	active, err := candidate.ActiveSnapshot(ctx)
	if err != nil {
		return nil, http.StatusBadRequest, errors.New("credential vault candidate cannot be rendered")
	}
	var policyEpoch int64
	if current := s.policies[t.subj]; current != nil {
		policyEpoch = current.revision
	}
	decision, err := buildSubjectDecision(active, policyEpoch, s.publishedOverlay, d.snapshots[t.subj], false)
	if err != nil || len(decision.payload) > defaultRevisionMaxSnapshotSize {
		return nil, http.StatusBadRequest, errors.New("invalid Vault decision snapshot")
	}
	p := &vaultPublication{store: store, candidate: candidate, snapshot: decision}
	if s.vaultFiles != nil {
		p.file, err = s.vaultFiles.storeFor(t.subj)
		if err != nil {
			return nil, http.StatusInternalServerError, errors.New("Vault file unavailable")
		}
		previous, err := p.file.Snapshot()
		if err != nil {
			return nil, http.StatusServiceUnavailable, errors.New("published Vault file unavailable")
		}
		p.beforeExists = previous.Exists()
		if p.beforeExists {
			data := previous.Data()
			vf, _, err := credentialvault.DecodeVaultFile(data)
			var expected int64
			if repair {
				expected = entry.fileMeta.revision
			} else {
				expected = published.vaultRevision
			}
			if err != nil || vf.Version != credentialvault.VaultFileVersion || vf.Incarnation != fence.RuntimeInstanceID || vf.AttachmentID != fence.AttachmentID || vf.Revision != expected {
				return nil, http.StatusServiceUnavailable, errors.New("published Vault file does not match registration and revision")
			}
			p.beforeDigest = sha256.Sum256(data)
		} else if (repair && entry.fileMeta.version == credentialvault.VaultFileVersion && entry.fileMeta.revision > 0) || (!repair && published.vaultRevision != 0) {
			return nil, http.StatusServiceUnavailable, errors.New("published Vault file is missing")
		}
		if candidate.Exists() {
			full, err := candidate.Full()
			if err != nil {
				return nil, http.StatusInternalServerError, errors.New("Vault candidate unavailable")
			}
			p.payload, err = credentialvault.EncodeVaultFile(fence.RuntimeInstanceID, fence.AttachmentID, full.Revision, credentialvault.VaultFileBody{Credentials: full.Credentials, Bindings: full.Bindings})
			if err != nil {
				return nil, http.StatusInternalServerError, errors.New("Vault candidate encoding failed")
			}
			storage, ok := p.file.(interface {
				StageRaw([]byte) (policy.StagedFile, error)
			})
			if !ok {
				return nil, http.StatusServiceUnavailable, errors.New("Vault storage lacks staged publication")
			}
			p.staged, err = storage.StageRaw(p.payload)
			if err != nil {
				return nil, http.StatusInternalServerError, errors.New("Vault staging failed")
			}
		}
	}
	intent := d.enqueuePublicationLocked(t, fence, p)
	result := make(chan vaultPublicationResult, 1)
	go s.finishVaultPublication(t, p, intent, action, result)
	return result, 0, nil
}

// Vault DELETE removes its file. Every Policy mutation writes a record,
// including the default-deny tombstone.
func (p *vaultPublication) fileShouldExist() bool {
	return p.policy != nil || p.candidate.Exists()
}

func (p *vaultPublication) matchesACK(t *vaultWriteTicket, intent fastSandboxSubjectIntent, ack fastSandboxSubjectACK) bool {
	return ack == p.receipt && ack.registration == t.registration && ack.authorityGeneration == t.authority &&
		ack.controlEpoch == t.epoch.handoff.ControlGeneration && ack.fence.Matches(intent.fence) &&
		ack.digest == p.snapshot.digest && ack.identity.VaultRevision == p.snapshot.vaultRevision && ack.identity.PolicyEpoch == p.snapshot.policyEpoch
}

func (d *fastSandboxSubjectDrain) enqueuePublicationLocked(t *vaultWriteTicket, fence subject.Fencing, p *vaultPublication) fastSandboxSubjectIntent {
	t.publication = p
	return d.enqueueInstallLocked(fastSandboxSubjectIntent{subj: t.subj, fence: fence, target: mustSubjectTarget(t.subj, fence), epoch: t.epoch, snapshot: p.snapshot, registration: t.registration, vaultTicket: t, writeACK: make(chan bool, 1)})
}

// After an uncertain filesystem operation, reconcile only the two exact images
// owned by this transaction. A readable name alone does not prove durability.
func (p *vaultPublication) persist(attempt int) error {
	if p.file == nil {
		return nil
	}
	if attempt > 0 {
		image, err := p.file.Snapshot()
		if err != nil {
			return err
		}
		if image.Exists() == p.fileShouldExist() && (!image.Exists() || bytes.Equal(image.Data(), p.payload)) {
			return restoreVaultFile(p.file, image)
		}
		if image.Exists() != p.beforeExists || image.Exists() && sha256.Sum256(image.Data()) != p.beforeDigest {
			return errors.New("unrecognized published file during promotion")
		}
	}
	var state policy.FileMutationState
	var err error
	switch {
	case !p.fileShouldExist():
		state, err = p.file.Delete()
	case attempt == 0:
		state, err = p.staged.Promote()
	default:
		state, err = p.file.SaveRaw(p.payload)
	}
	if err == nil && state != policy.FileCommitted {
		return errors.New("file publication did not confirm durability")
	}
	return err
}

func (s *fastSandboxPolicyServer) finishVaultPublication(t *vaultWriteTicket, p *vaultPublication, intent fastSandboxSubjectIntent, action string, result chan<- vaultPublicationResult) {
	defer p.candidate.Discard()
	if p.staged != nil {
		defer p.staged.Discard()
	}
	var installed bool
	select {
	case installed = <-intent.writeACK:
	case <-t.cancelled:
	case <-t.epoch.ctx.Done():
	case <-s.subjectDrain.done:
	}

	var outcome vaultPublicationResult
	defer func() { result <- outcome }()
	for attempt := 0; ; attempt++ {
		s.policyCommitMu.Lock()
		s.mu.Lock()
		d := s.subjectDrain
		if !d.ownsVaultWrite(t) {
			s.mu.Unlock()
			s.policyCommitMu.Unlock()
			return
		}
		exact := installed && p.matchesACK(t, intent, d.acked[t.subj])
		retry := false
		if exact {
			err := p.persist(attempt)
			if err == nil && action == "import" {
				err = s.vaultFiles.unsealPublished(t.subj)
			}
			if err == nil {
				outcome.state, err = p.store.CommitCandidate(p.candidate)
				if err == nil {
					d.snapshots[t.subj] = p.snapshot
					d.refreshHTTPOriginsLocked(t.subj, p.snapshot)
					delete(d.promotionFailures, t.subj)
					delete(d.unknownVaults, t.subj)
					entry := s.vaults[t.subj]
					entry.degraded = ""
					entry.fileMeta = vaultFileMetadata{}
					if p.file != nil && p.snapshot.vaultRevision > 0 {
						entry.fileMeta = vaultFileMetadata{version: credentialvault.VaultFileVersion, revision: p.snapshot.vaultRevision}
					}
					s.setSubjectVaultEntryLocked(t.subj, entry)
					outcome.ok = true
					if action == "import" {
						entry := s.vaults[t.subj]
						entry.sealed = false
						s.setSubjectVaultEntryLocked(t.subj, entry)
					}
					logVaultCommitted(t.subj, action, outcome.state, 0)
				}
			} else {
				retry = attempt < 2
			}
			if !outcome.ok {
				// A new child must not replay the old memory image during
				// backoff if rename or unlink may already have succeeded.
				d.markPublicationFailureLocked(t.subj, "vault_promotion_unconfirmed")
			}
		}
		if !retry {
			// A definitive prepare failure leaves the published slice intact.
			// A terminal response after Commit keeps the gate until replacement.
			if exact && !outcome.ok {
				d.suspendVaultLocked(t.subj, intent.fence)
			}
			if exact || !p.committing {
				t.publication = nil
				d.releaseVaultWrite(t)
			}
			d.wakeACKWaitersLocked(t.subj)
		}
		s.mu.Unlock()
		s.policyCommitMu.Unlock()
		if !retry {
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
