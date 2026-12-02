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

// Vault snapshot transfer across pause/resume (OSEP-0022 "Vault Lifecycle").
// VAULT_EXPORT copies the subject's vault file into the snapshot bundle
// strictly before the runtime teardown and seals the subject; VAULT_IMPORT
// lands the bundle file re-stamped with the restored fence — the only
// authorized incarnation transfer — through the same commit protocol as the
// relay writes. The invocation side (driver/Fastlet hooks, snapshot manifest)
// is platform work: until it lands this slice is unit-test only.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/alibaba/opensandbox/egress/pkg/actionhandler"
	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/log"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

// maxVaultSnapshotBytes bounds a bundle read: the largest valid vault file
// is a max relay body plus the encoded envelope — anything over this is not
// a v1 vault file.
const maxVaultSnapshotBytes = credentialvault.MaxEncodedVaultFileBytes

var errVaultSnapshotTooLarge = fmt.Errorf("vault bundle file exceeds %d bytes", maxVaultSnapshotBytes)

// reservesPath reports whether a driver-provided snapshot path resolves
// inside the vault persistence directory — reserved for per-subject vault
// files (an export target there could clobber another subject's vault).
func (p *vaultPersistence) reservesPath(path string) bool {
	return reservesPathUnder(p.dir, path)
}

// reservesPathUnder is the shared path-reservation check for the per-subject
// state directories: only the parent chain may be outside; children whose
// names begin with dots (e.g. "..victim.json") are inside the reserved
// subtree. Uncomparable paths fail closed.
func reservesPathUnder(dir, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	if err != nil {
		// Uncomparable — fail closed.
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Protected by s.mu. A registration is unique even across same-fence replay.
func (s *fastSandboxPolicyServer) snapshotExportingLocked(subj subject.Subject) bool {
	registration := s.snapshotExports[subj]
	return registration != 0 && s.subjectDrain != nil && s.subjectDrain.registrations[subj] == registration
}

func (s *fastSandboxPolicyServer) reserveSnapshotExportLocked(subj subject.Subject) (uint64, error) {
	if d := s.subjectDrain; d != nil && d.tlsAdmission {
		registration := d.registrations[subj]
		if registration == 0 {
			return 0, errors.New("subject registration unavailable for snapshot export")
		}
		if s.snapshotExportingLocked(subj) {
			return 0, errSubjectExportInProgress
		}
		if s.snapshotExports == nil {
			s.snapshotExports = make(map[subject.Subject]uint64)
		}
		s.snapshotExports[subj] = registration
		return registration, nil
	}
	return 0, nil
}

func (s *fastSandboxPolicyServer) releaseSnapshotExport(subj subject.Subject, registration uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshotExports[subj] == registration {
		delete(s.snapshotExports, subj)
	}
}

func (s *fastSandboxPolicyServer) checkSnapshotMutationLocked(subj subject.Subject) error {
	if s.vaultPublicationBusyLocked(subj) {
		return errVaultPublicationPending
	}
	if s.snapshotExportingLocked(subj) {
		return errSubjectExportInProgress
	}
	return nil
}

// applyVaultExport copies the subject's vault file into the bundle target and
// marks the subject sealed (SnapshotTransfer.Seal absent/true — the
// checkpoint flow); Seal=false is the seal-free template carry: the record
// is copied verbatim and the source keeps full relay CRUD. A subject
// without a vault file just seals (checkpoint) / exports nothing
// (template). Any
// failure leaves the subject unsealed and active; what the pause flow does
// with that is the caller's call — the fast-sandbox driver fails the pause
// checkpoint, so the teardown never runs without a bundle. A retried export
// re-copies idempotently (while sealed no vault op can change the source).
//
// Three phases: guards + a consistent source image under s.mu, the
// driver-owned copy without the lock (it may be slow; every action and vault
// op goes through s.mu), then a re-check under the lock — sealed only if the
// source is still the exact copied image, else 409. The recovery latch
// rejects the export in both guarded phases: with on-disk state unconfirmed,
// the copy plus the teardown purge would make uncertain bytes the only
// surviving vault content.
func (s *fastSandboxPolicyServer) applyVaultExport(env *actionhandler.Envelope) (int, error) {
	if s.vaultFiles == nil {
		return http.StatusInternalServerError, errors.New("vault export requires vault persistence (OPENSANDBOX_EGRESS_VAULT_DIR)")
	}
	subj := subject.FromSandboxUID(env.Sandbox.UID)
	fence := subject.FromRevision(env)
	target := strings.TrimSpace(env.Snapshot.Path)
	if s.reservesStatePath(target) {
		return http.StatusBadRequest, fmt.Errorf("vault bundle target %q must not live under a per-subject state directory", target)
	}
	// A subject that never registered (a sandbox created without an egress
	// binding, or after terminal cleanup) has no vault to carry: 200 so the
	// checkpoint proceeds — a 404 would fail every pause of a binding-less
	// sandbox. A registered subject under a stale fence still fails below.
	// Registry reads before the lock acquisitions (lock order: registry →
	// s.mu, see handleVaultRelayWrite).
	regFence, registered := s.reg.Fence(subj)
	if !registered {
		log.Infof("vault export: subject %s not registered; no vault to carry, checkpoint proceeds without it", subj)
		return http.StatusOK, nil
	}

	// Pair the export reservation with the existing policy commit ordering.
	s.policyCommitMu.Lock()
	s.mu.Lock()
	snap, status, err := s.exportSourceImageLocked(subj, fence, regFence, registered)
	var registration uint64
	if err == nil {
		registration, err = s.reserveSnapshotExportLocked(subj)
		if err != nil {
			status = http.StatusServiceUnavailable
		}
	}
	s.mu.Unlock()
	s.policyCommitMu.Unlock()
	if err != nil {
		return status, err
	}
	if registration != 0 {
		defer s.releaseSnapshotExport(subj, registration)
	}

	// Phase 2: no lock held across the driver-owned write.
	if snap.Exists() {
		bundle, err := s.vaultFiles.newFile(target)
		if err != nil {
			return http.StatusInternalServerError, fmt.Errorf("vault bundle target unavailable: %w", err)
		}
		state, err := bundle.SaveRaw(snap.Data())
		if err != nil || state != policy.FileCommitted {
			return http.StatusInternalServerError, fmt.Errorf("vault bundle copy failed (state %v): %v", state, err)
		}
	}

	// Phase 3: re-check + seal; the fence is re-read fresh so a rebind
	// during the copy fails the export.
	regFence, registered = s.reg.Fence(subj)
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if registration != 0 && s.subjectDrain.registrations[subj] != registration {
		return http.StatusConflict, errors.New("subject registration changed during snapshot export")
	}
	live, status, err := s.exportSourceImageLocked(subj, fence, regFence, registered)
	if err != nil {
		return status, err
	}
	if live.Exists() != snap.Exists() || (snap.Exists() && !bytes.Equal(live.Data(), snap.Data())) {
		return http.StatusConflict, fmt.Errorf("vault file changed during export for subject %s; bundle copy not sealed", subj)
	}
	if !snap.Exists() {
		// Nothing to carry: a previous attempt may have left stale bytes at
		// the target — remove them, or a later import would restore
		// credentials deleted during the pause.
		bundle, err := s.vaultFiles.newFile(target)
		if err != nil {
			return http.StatusInternalServerError, fmt.Errorf("vault bundle target unavailable: %w", err)
		}
		state, err := bundle.Delete()
		if err != nil || (state != policy.FileCommitted && state != policy.FileUnchanged) {
			return http.StatusInternalServerError, fmt.Errorf("vault bundle removal failed (state %v): %v", state, err)
		}
	}
	// Seal-free template carry: the record was copied verbatim and the
	// source keeps full relay CRUD — no latch, bookkeeping untouched. (The
	// vault blob is carried as-is; encryption at rest is a deferred TODO in
	// the vault persist layer, and clone isolation is key scoping, not the
	// blob.)
	if !env.Snapshot.Sealed() {
		if snap.Exists() {
			log.Infof("subject %s: vault exported to snapshot bundle, seal-free (template carry)", subj)
		} else {
			log.Infof("subject %s: no vault file to export, seal-free (template carry)", subj)
		}
		return http.StatusOK, nil
	}
	// Durable seal first: a restart before REMOVE_BINDING must reload the
	// entry sealed, or relay writes would stale the taken bundle.
	if err := s.vaultFiles.seal(subj); err != nil {
		return http.StatusInternalServerError, fmt.Errorf("vault seal marker: %w", err)
	}
	s.vaultForLocked(subj, fence)
	e := s.vaults[subj]
	e.sealed = true
	s.setSubjectVaultEntryLocked(subj, e)
	if snap.Exists() {
		log.Infof("subject %s: vault exported to snapshot bundle, subject sealed", subj)
	} else {
		log.Infof("subject %s: no vault file to export, subject sealed", subj)
	}
	return http.StatusOK, nil
}

// exportSourceImageLocked runs the export guards and returns a consistent
// image of the subject's vault file. regFence/registered are the caller's
// pre-read of the registration (lock order: registry → s.mu, see
// applyVaultExport). Callers hold s.mu.
func (s *fastSandboxPolicyServer) exportSourceImageLocked(subj subject.Subject, fence subject.Fencing, regFence subject.Fencing, registered bool) (*policy.PolicyFileSnapshot, int, error) {
	if s.subjectRebindingLocked(subj) {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("subject rebind in progress")
	}
	if s.vaultPublicationBusyLocked(subj) {
		return nil, http.StatusServiceUnavailable, errVaultPublicationPending
	}
	if !registered {
		return nil, http.StatusNotFound, fmt.Errorf("vault export for unknown subject %s", subj)
	}
	if !regFence.Matches(fence) {
		return nil, http.StatusConflict, fmt.Errorf("stale vault export (fence mismatch) for subject %s", subj)
	}
	if !s.fenceMatchesLocked(subj, fence) {
		// Purged between the pre-read and the lock — the stale envelope
		// lost the race with a rebind. The registered-fence mismatch above
		// already covers the plain stale case.
		return nil, http.StatusNotFound, fmt.Errorf("vault export for unknown subject %s", subj)
	}
	if recovery := s.vaultRecovery.Load(); recovery != nil {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("vault persistence recovery required: %s", recovery.reason)
	}
	if entry, ok := s.vaults[subj]; ok {
		if entry.vaultStateUnknown {
			return nil, http.StatusServiceUnavailable, errors.New("vault state is unknown; refusing snapshot export")
		}
		if entry.fileMeta.version >= credentialvault.VaultFileVersion2 {
			return nil, http.StatusConflict, errors.New("v2 vault state is read-only until lineage-aware restore is supported")
		}
	}
	fs, err := s.vaultFiles.storeFor(subj)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("vault file store unavailable: %w", err)
	}
	snap, err := fs.Snapshot()
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("vault file snapshot: %w", err)
	}
	if snap.Exists() {
		// The current reader can expose v2 state read-only but cannot restore
		// its ordering lineage. Refuse before copying, sealing, or deleting a
		// stale bundle; treating it as absent would make a successful snapshot
		// impossible to restore.
		vf, _, decErr := credentialvault.DecodeVaultFile(snap.Data())
		if errors.Is(decErr, credentialvault.ErrUnsupportedFileVersion) || (decErr == nil && vf.Version >= credentialvault.VaultFileVersion2) {
			return nil, http.StatusConflict, fmt.Errorf("v2 or unknown vault state cannot be exported before lineage-aware restore is supported")
		}
		// Carry only bytes attributable to the registered fence: a leftover
		// from a previous incarnation (purge failed) or a corrupt v1 file is
		// treated as absent, preserving the legacy behavior.
		if decErr != nil || vf.Incarnation != regFence.RuntimeInstanceID || vf.AttachmentID != regFence.AttachmentID {
			what := "unattributable fence"
			if decErr != nil {
				what = "unreadable"
			}
			log.Infof("subject %s: vault file not carried (%s)", subj, what)
			return policy.NewFileSnapshot("", nil, false), 0, nil
		}
	}
	return snap, 0, nil
}

// applyVaultImport lands the bundle file as the subject's vault file,
// re-stamped with the restored fence from the envelope (restore may land on
// any Pod, so the recorded incarnation is replaced, not compared). The file
// goes through the commit protocol; the vault activates at the same
// data-plane-ready barrier as policy.
//
// The bundle is read and decoded before the lock. Delivery is at-least-once:
// a local revision newer than the bundle acks idempotently — relay writes
// after the first import are never rolled back. Unregistered (before
// SET_BINDING), check static TLS selectors before landing the file. Registration
// validates the rest against its replayed policy. Registered imports run full
// validation on a scratch store before replacing the last good revision.
func (s *fastSandboxPolicyServer) applyVaultImport(ctx context.Context, env *actionhandler.Envelope) (int, error) {
	if s.vaultFiles == nil {
		return http.StatusInternalServerError, errors.New("vault import requires vault persistence (OPENSANDBOX_EGRESS_VAULT_DIR)")
	}
	subj := subject.FromSandboxUID(env.Sandbox.UID)
	fence := subject.FromRevision(env)
	source := strings.TrimSpace(env.Snapshot.Path)
	if s.reservesStatePath(source) {
		return http.StatusBadRequest, fmt.Errorf("vault bundle source %q must not live under a per-subject state directory", source)
	}

	registration, status, err := s.captureSubjectImport(subj, fence)
	if err != nil {
		return status, err
	}
	// Read before locking; a missing/oversized/unreadable source is
	// permanent — the fastlet retry cannot repair it.
	data, err := readVaultBundle(source)
	if errors.Is(err, fs.ErrNotExist) {
		return http.StatusNotFound, fmt.Errorf("vault bundle file %q does not exist", source)
	}
	if errors.Is(err, errVaultSnapshotTooLarge) {
		return http.StatusBadRequest, err
	}
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("vault bundle read failed: %w", err)
	}
	vf, body, err := credentialvault.DecodeVaultFile(data)
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid vault bundle file: %v", err)
	}
	if vf.Version != credentialvault.VaultFileVersion {
		return http.StatusConflict, fmt.Errorf("v%d vault bundles are read-only until lineage-aware import is supported", vf.Version)
	}
	if registration != nil {
		publication, status, err := s.stageRegisteredVaultImport(ctx, registration, fence, vf, body)
		if err != nil || publication == nil {
			return status, err
		}
		wait, cancel := context.WithTimeout(ctx, subjectLifecycleDeadline)
		defer cancel()
		select {
		case outcome := <-publication:
			if outcome.ok {
				return http.StatusOK, nil
			}
		case <-wait.Done():
		}
		return http.StatusServiceUnavailable, errors.New(vaultProxyInstallationNotConfirmed)
	}
	// The authorized incarnation transfer.
	payload, err := credentialvault.EncodeVaultFile(fence.RuntimeInstanceID, fence.AttachmentID, vf.Revision, body)
	if err != nil {
		return http.StatusInternalServerError, fmt.Errorf("vault bundle re-stamp failed: %w", err)
	}

	// The whole import holds policyCommitMu (vault-write parity with
	// handleVaultRelayWrite): the validation policy and the registration
	// fence cannot change between the pre-reads and the commit. Lock
	// order: policyCommitMu → registry → s.mu.
	if s.subjectRebinding(subj) {
		return http.StatusServiceUnavailable, fmt.Errorf("subject rebind in progress")
	}
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	validation := s.vaultValidationPolicy(subj)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subjectRebindingLocked(subj) {
		return http.StatusServiceUnavailable, fmt.Errorf("subject rebind in progress")
	}
	if err := s.checkSnapshotMutationLocked(subj); err != nil {
		return http.StatusServiceUnavailable, err
	}
	// The latch freezes every vault file mutation; only a restart
	// reconciles (relay-write parity).
	if recovery := s.vaultRecovery.Load(); recovery != nil {
		return http.StatusServiceUnavailable, fmt.Errorf("vault persistence recovery required: %s", recovery.reason)
	}
	d := s.subjectDrain
	if d != nil && d.tlsAdmission && d.registrations[subj] != 0 {
		return http.StatusServiceUnavailable, errors.New("subject registered during Vault import")
	}
	preRegistration := d != nil && d.tlsAdmission && env.APIVersion == constants.ActionsAPIVersion
	if preRegistration {
		if owner, known := s.subjFence[subj]; known {
			if owner != fence {
				return http.StatusConflict, errors.New("stale Vault import")
			}
			return http.StatusServiceUnavailable, errors.New("Vault import registration unavailable")
		}
	}
	if entry, ok := s.vaults[subj]; ok {
		if entry.vaultStateUnknown {
			return http.StatusServiceUnavailable, errors.New("vault state is unknown; refusing snapshot import")
		}
		if entry.fileMeta.version >= credentialvault.VaultFileVersion2 {
			return http.StatusConflict, errors.New("v2 vault state is read-only until lineage-aware writes are supported")
		}
	}
	// At-least-once delivery: never roll a newer local revision back. The
	// guard requires the stored fence to match the envelope — a newer file
	// under an old incarnation is stale local state the import must
	// supersede, not ack.
	fileStore, fsErr := s.vaultFiles.storeFor(subj)
	if fsErr != nil {
		return http.StatusInternalServerError, fmt.Errorf("vault file store unavailable: %w", fsErr)
	}
	current, snapErr := fileStore.Snapshot()
	if snapErr != nil {
		return http.StatusInternalServerError, fmt.Errorf("vault file snapshot: %w", snapErr)
	}
	repeatedRevision := false
	if current.Exists() {
		curVF, curBody, decErr := credentialvault.DecodeVaultFile(current.Data())
		if decErr != nil && errors.Is(decErr, credentialvault.ErrUnsupportedFileVersion) {
			return http.StatusConflict, errors.New("local vault file uses an unsupported schema; refusing to overwrite it")
		}
		if decErr == nil && curVF.Version != credentialvault.VaultFileVersion {
			return http.StatusConflict, errors.New("local v2 vault state is read-only until lineage-aware writes are supported")
		}
		if preRegistration && decErr != nil {
			return http.StatusServiceUnavailable, errors.New("local Vault file identity unavailable")
		}
		if decErr == nil && curVF.Incarnation == fence.RuntimeInstanceID && curVF.AttachmentID == fence.AttachmentID {
			if curVF.Revision > vf.Revision {
				log.Infof("subject %s: vault import superseded (local revision %d > bundle revision %d), idempotent ack", subj, curVF.Revision, vf.Revision)
				return http.StatusOK, nil
			}
			if preRegistration && curVF.Revision == vf.Revision {
				if !credentialvault.SameSubjectVaultInputs(vf.Revision, curBody, body) {
					return http.StatusConflict, errors.New("Vault bundle conflicts with the published revision")
				}
				repeatedRevision = true
			}
		}
	}
	// Commit-time fence re-validation against our own record (subjFence —
	// see fenceMatchesLocked): an unknown fence means unregistered (the
	// bundle lands for the next registration), a mismatched one is stale.
	registered := s.fenceMatchesLocked(subj, fence)
	if _, known := s.subjFence[subj]; known && !registered {
		return http.StatusConflict, fmt.Errorf("stale vault import (fence mismatch) for subject %s", subj)
	}
	if registered {
		// Validate before any durable effect — a permanently broken bundle
		// is a 400 with last-good kept, never half-open.
		err = s.validateImportedVault(vf, body, validation)
	} else {
		err = credentialvault.ValidateImportedTLSBindings(body.Bindings, s.staticPassthrough)
	}
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("vault bundle rejected: %v", err)
	}
	// Even an identical replay changes the seal. Its bindings must satisfy
	// the destination Pool's current static TLS passthrough configuration.
	if repeatedRevision {
		return s.vaultFiles.confirmImportUnseal(subj)
	}
	err = s.persistVaultCandidateLocked(
		subj,
		func(fs vaultFileStore) (policy.FileMutationState, error) {
			return fs.SaveRaw(payload)
		},
		func() error {
			if preRegistration {
				// Keep the newly landed file if confirming the subsequent unseal
				// fails. A repeated delivery can then finish that exact revision.
				return nil
			}
			if !registered {
				// Before SET_BINDING: registration reloads and validates.
				return s.vaultFiles.unseal(subj)
			}
			return s.installImportedVaultLocked(subj, fence, vf, body, validation)
		},
	)
	if err != nil {
		log.Errorf("subject %s: vault import failed: %v", subj, err)
		status := http.StatusInternalServerError
		if recovery := s.vaultRecovery.Load(); recovery != nil {
			status = http.StatusServiceUnavailable
		}
		return status, errors.New("vault import persistence failure")
	}
	if preRegistration {
		if status, err := s.vaultFiles.confirmImportUnseal(subj); err != nil {
			return status, err
		}
	}
	if registered {
		s.recordSubjectSnapshotLocked(subj, fence)
		log.Infof("subject %s: vault imported from snapshot bundle (revision %d, re-stamped to %s/%s)",
			subj, vf.Revision, fence.RuntimeInstanceID, fence.AttachmentID)
	} else {
		log.Infof("subject %s: vault bundle landed for the next registration (revision %d, re-stamped to %s/%s)",
			subj, vf.Revision, fence.RuntimeInstanceID, fence.AttachmentID)
	}
	return http.StatusOK, nil
}

// Unregistered imports land for later SET_BINDING. A registered import owns
// its exact proxy incarnation before opening the driver-provided bundle.
func (s *fastSandboxPolicyServer) captureSubjectImport(subj subject.Subject, fence subject.Fencing) (*vaultWriteTicket, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.subjectDrain
	if d == nil || !d.tlsAdmission || d.registrations[subj] == 0 {
		return nil, 0, nil
	}
	if !s.fenceMatchesLocked(subj, fence) {
		return nil, http.StatusConflict, errors.New("stale snapshot import")
	}
	if err := s.checkSnapshotMutationLocked(subj); err != nil {
		return nil, http.StatusServiceUnavailable, err
	}
	if d.current == nil || d.current.ctx.Err() != nil || s.subjectRebindingLocked(subj) {
		return nil, http.StatusServiceUnavailable, errors.New("snapshot import admission unavailable")
	}
	return &vaultWriteTicket{
		subj: subj, epoch: d.current, registration: d.registrations[subj], authority: d.authorityGenerations[subj],
	}, 0, nil
}

func (s *fastSandboxPolicyServer) stageRegisteredVaultImport(ctx context.Context, registration *vaultWriteTicket, fence subject.Fencing, vf credentialvault.VaultFile, body credentialvault.VaultFileBody) (<-chan vaultPublicationResult, int, error) {
	s.policyCommitMu.Lock()
	defer s.policyCommitMu.Unlock()
	validation := s.vaultValidationPolicy(registration.subj)
	s.mu.Lock()
	defer s.mu.Unlock()
	subj := registration.subj
	d := s.subjectDrain
	if ctx.Err() != nil || !d.currentVaultRegistration(registration) || d.vaultWriters[subj] != nil || len(d.vaultWriters) >= fastSandboxRevisionMaxSubjects || s.subjectRebindingLocked(subj) || s.vaultRecoveryActive() {
		return nil, http.StatusServiceUnavailable, errors.New("Vault import admission changed")
	}
	store := s.vaultForLocked(subj, fence)
	entry := s.vaults[subj]
	if entry.fileMeta.version >= credentialvault.VaultFileVersion2 && !entry.vaultStateUnknown {
		return nil, http.StatusConflict, errors.New("v2 vault state is read-only until lineage-aware writes are supported")
	}
	if !s.subjectVaultAuthoritativeLocked(subj) || store == nil {
		return nil, http.StatusServiceUnavailable, errors.New("published v1 Vault unavailable")
	}
	if err := s.checkSnapshotMutationLocked(subj); err != nil {
		return nil, http.StatusServiceUnavailable, err
	}
	if current := d.snapshots[subj]; current != nil && current.vaultRevision >= vf.Revision {
		if !s.registeredImportPublishedLocked(ctx, subj, fence, current, store, validation) {
			return nil, http.StatusServiceUnavailable, errors.New("published Vault file or proxy installation not confirmed")
		}
		if current.vaultRevision == vf.Revision {
			if !store.MatchesReload(vf.Revision, credentialvault.CreateRequest(body), validation) {
				return nil, http.StatusConflict, errors.New("Vault bundle conflicts with the published revision")
			}
			// Complete a matching pause/resume without advancing the receiver's
			// decision or disturbing a later export of a superseding revision.
			if code, err := s.vaultFiles.confirmImportUnseal(subj); err != nil {
				return nil, code, err
			}
			entry.sealed = false
			s.setSubjectVaultEntryLocked(subj, entry)
		}
		return nil, http.StatusOK, nil
	}
	candidate, err := store.PrepareReload(vf.Revision, credentialvault.CreateRequest(body), validation)
	if err != nil {
		return nil, http.StatusBadRequest, errors.New("invalid Vault bundle")
	}
	ticket := d.newVaultWriteTicket(subj)
	wait, code, err := s.stageVaultPublicationLocked(ctx, ticket, fence, store, candidate, "import")
	if err != nil {
		d.releaseVaultWrite(ticket)
		candidate.Discard()
	}
	return wait, code, err
}

// A repeated import may reuse a published decision only when the file,
// complete store inputs and receiver receipt still describe that registration.
func (s *fastSandboxPolicyServer) registeredImportPublishedLocked(ctx context.Context, subj subject.Subject, fence subject.Fencing, current *fastSandboxSubjectSnapshot, store *credentialvault.Store, validation *policy.NetworkPolicy) bool {
	if !s.subjectSnapshotAcknowledgedLocked(subj, fence) {
		return false
	}
	d := s.subjectDrain
	identity := d.acked[subj].identity
	if identity.ControlGeneration != d.current.handoff.ControlGeneration ||
		identity.SubjectGeneration != mustSubjectTarget(subj, fence).SubjectGeneration || identity.DecisionEpoch < 1 ||
		identity.VaultRevision != current.vaultRevision || identity.PolicyEpoch != current.policyEpoch || identity.Digest != hex.EncodeToString(current.digest[:]) {
		return false
	}
	active, err := store.ActiveSnapshotWithContext(ctx)
	if err != nil || active.Revision != current.vaultRevision {
		return false
	}
	payload, err := credentialvault.MarshalDecisionSnapshot(active, current.policyEpoch)
	if err != nil || sha256.Sum256(payload) != current.digest {
		return false
	}
	file, err := s.vaultFiles.storeFor(subj)
	if err != nil {
		return false
	}
	image, err := file.Snapshot()
	if err != nil || !image.Exists() {
		return false
	}
	vf, body, err := credentialvault.DecodeVaultFile(image.Data())
	return err == nil && vf.Version == credentialvault.VaultFileVersion && vf.Revision == current.vaultRevision &&
		vf.Incarnation == fence.RuntimeInstanceID && vf.AttachmentID == fence.AttachmentID &&
		store.MatchesReload(vf.Revision, credentialvault.CreateRequest(body), validation)
}

func (p *vaultPersistence) confirmImportUnseal(subj subject.Subject) (int, error) {
	if err := p.unsealPublished(subj); err != nil {
		return http.StatusServiceUnavailable, errors.New("Vault unseal not confirmed")
	}
	return http.StatusOK, nil
}

// A successful credential-bound import confirms removal of the seal, including
// after retrying a previous unlink whose directory sync failed.
func (p *vaultPersistence) unsealPublished(subj subject.Subject) error {
	path, err := p.markerFor(subj)
	if err != nil {
		return err
	}
	file, err := p.newFile(path)
	if err != nil {
		return err
	}
	return restoreVaultFile(file, policy.NewFileSnapshot(path, nil, false))
}

// installImportedVaultLocked binds the imported revision into the live
// per-subject slice under the restored fence, replacing any stale entry.
// The slice is only replaced once Reload accepts — a failure leaves the live
// entry untouched while the commit protocol rolls the file back.
// validation is the caller's pre-computed vault validation policy
// (lock order: registry → s.mu, see vaultValidationPolicy).
func (s *fastSandboxPolicyServer) installImportedVaultLocked(subj subject.Subject, fence subject.Fencing, vf credentialvault.VaultFile, body credentialvault.VaultFileBody, validation *policy.NetworkPolicy) error {
	pol := validation
	entry, ok := s.vaults[subj]
	if !ok || entry.fence != fence {
		entry = vaultEntry{store: s.newSubjectStore(), fence: fence}
	}
	if err := entry.store.Reload(vf.Revision, credentialvault.CreateRequest(body), pol); err != nil {
		return err
	}
	// Unseal only after the store accepted — a failed apply rolls the file
	// back and keeps the seal.
	if err := s.vaultFiles.unseal(subj); err != nil {
		return err
	}
	entry.sealed = false
	s.setSubjectVaultEntryLocked(subj, entry)
	return nil
}

// validateImportedVault runs the imported revision through the exact Reload
// the live install will use, on a scratch store.
func (s *fastSandboxPolicyServer) validateImportedVault(vf credentialvault.VaultFile, body credentialvault.VaultFileBody, pol *policy.NetworkPolicy) error {
	scratch := s.newSubjectStore()
	return scratch.Reload(vf.Revision, credentialvault.CreateRequest(body), pol)
}

// readVaultBundle reads the driver-staged bundle source with a hard size
// cap — a read-only lookup in the driver's trust domain, so plain bounded
// I/O suffices (writes keep the hardened atomic machinery).
func readVaultBundle(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxVaultSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxVaultSnapshotBytes {
		return nil, errVaultSnapshotTooLarge
	}
	return data, nil
}
