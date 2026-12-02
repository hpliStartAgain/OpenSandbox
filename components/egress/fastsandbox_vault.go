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

// Relay-only vault surface (OSEP-0022): /vault/{sandboxUid} terminates the
// FastPath handler-relay (server → FastPath → Fastlet → this loopback
// listener); the Fastlet's relay hop is the only caller. Internal, versioned
// contract — specs/egress-api.yaml (sidecar) is unchanged.
//
// Sidecar-parity semantics: POST create-only (409 on exists), PUT full
// replace with optional expectedRevision (412 on mismatch, creates when
// absent), GET the full revision INCLUDING values (server-side PATCH merges
// against it), DELETE keeps the policy. Unregistered subject → 404, never
// cached; expectedIncarnation mismatch → 412; validation failure → 400 NACK
// keeping last-good. Shares the per-subject store with the mitm addon's
// active-vault socket.
//
// Actions v1 credential-bound writes stage the Vault, confirm the exact proxy
// installation, then publish the durable file and in-memory revision.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/log"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

const vaultProxyInstallationNotConfirmed = "Vault write: proxy installation not confirmed"

// validVaultSubjectID keeps the path-derived UID opaque: bounded, no
// separators, dot-segments, or control characters — it names the subject's
// vault file once persistence lands.
func validVaultSubjectID(uid string) bool {
	if uid == "" || len(uid) > 128 || uid == "." || uid == ".." {
		return false
	}
	for _, r := range uid {
		if r == '/' || r == '\\' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// handleVaultRelay serves /vault/{sandboxUid} for all four relay verbs.
func (s *fastSandboxPolicyServer) handleVaultRelay(w http.ResponseWriter, r *http.Request) {
	var respond func()
	// In v2 compatibility mode release the owner stripe before waiting for IPC.
	defer func() {
		if respond != nil {
			respond()
		}
	}()
	prefix := constants.VaultRelayPathPrefix
	if s.actionsAPIVersion == constants.ActionsAPIVersionV2 {
		prefix = constants.ActionsV2VaultRelayPathPrefix
	}
	uid := strings.TrimPrefix(r.URL.Path, prefix)
	if !validVaultSubjectID(uid) {
		http.Error(w, "missing or invalid sandbox uid in path", http.StatusBadRequest)
		return
	}
	if s.actionsAPIVersion == constants.ActionsAPIVersionV2 {
		ownerLock := s.ownerLock(subject.FromSandboxUID(uid))
		ownerLock.RLock()
		defer ownerLock.RUnlock()
	}
	if !s.validateRelayOwner(w, r, uid) {
		return
	}
	subj := subject.FromSandboxUID(uid)
	if s.actionsAPIVersion == constants.ActionsAPIVersionV2 && r.Method != http.MethodGet {
		record, err := s.readOwnerRecord(subj)
		if err != nil || record != nil && record.VaultContract != nil {
			http.Error(w, "Vault writer requires the conditional state endpoint", http.StatusPreconditionRequired)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		full, status, msg, err := s.readRelayVault(r, subj)
		if status != 0 {
			http.Error(w, msg, status)
			return
		}
		if err != nil {
			writeVaultRelayError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, full)
	case http.MethodPost, http.MethodPut, http.MethodDelete:
		respond = s.handleVaultRelayWrite(w, r, subj)
	default:
		w.Header().Set("Allow", "GET, POST, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// Only the internal relay transports caller provenance. The store still checks
// the effective expectedRevision at commit admission, including server-side CAS.
type relayVaultReplace struct {
	credentialvault.ReplaceRequest
	CallerSuppliedExpectedRevision bool `json:"callerSuppliedExpectedRevision,omitempty"`
	// Allow editing a full relay GET and PUTting it back in all mode.
	PatchRequiresExpectedRevision bool `json:"patchRequiresExpectedRevision,omitempty"`
}

type relayVaultRevision struct {
	credentialvault.FullRevision
	PatchRequiresExpectedRevision bool `json:"patchRequiresExpectedRevision"`
}

func (s *fastSandboxPolicyServer) patchRequiresRevisionLocked() bool {
	return s.subjectDrain != nil && s.subjectDrain.tlsAdmission
}

func (req relayVaultReplace) hasCallerRevision() bool {
	return req.CallerSuppliedExpectedRevision && req.ExpectedRevision != nil
}

// handleVaultRelayWrite serves POST (create-only), PUT (full replace) and
// DELETE.
//
// The body is parsed BEFORE the server lock: a stalled client must never be
// able to hold s.mu (healthz, addon dispatch, and all other subjects' traffic
// go through it) by dribbling bytes — the listener read timeouts are the
// second line of defense.
//
// Validation and staging run under the mutation locks. A v1 credential-bound
// transaction waits for the receiver outside them and checks its registration
// again before publishing. Transport and persistence errors omit host paths.
func (s *fastSandboxPolicyServer) handleVaultRelayWrite(w http.ResponseWriter, r *http.Request, subj subject.Subject) func() {
	var (
		createReq  credentialvault.CreateRequest
		replaceReq relayVaultReplace
	)
	switch r.Method {
	case http.MethodPost:
		if err := credentialvault.ReadJSON(r, &createReq); err != nil {
			http.Error(w, "invalid credential vault request: "+err.Error(), http.StatusBadRequest)
			return nil
		}
	case http.MethodPut:
		if err := credentialvault.ReadJSON(r, &replaceReq); err != nil {
			http.Error(w, "invalid credential vault replace request: "+err.Error(), http.StatusBadRequest)
			return nil
		}
	case http.MethodDelete:
		// No body.
	}
	// The body has been consumed; a late response must not try to read it.
	r.Body.Close()

	if s.subjectRebindingNow(subj) {
		http.Error(w, "subject rebind in progress", http.StatusServiceUnavailable)
		return nil
	}
	// Capture the request identity before either serialization lock. A queued
	// headerless write must not adopt a successor published while it waits.
	fence, registered := s.reg.Fence(subj)
	if !registered {
		return func() { http.Error(w, "unknown subject", http.StatusNotFound) }
	}
	ticket, status := s.admitVaultWrite(r.Context(), subj, fence)
	if status != 0 {
		return func() { http.Error(w, "Vault write admission unavailable", status) }
	}
	transferred := false
	defer func() {
		if ticket != nil && !transferred {
			s.mu.Lock()
			s.subjectDrain.releaseVaultWrite(ticket)
			s.mu.Unlock()
		}
	}()
	// Capture a response while committing; no network output holds s.mu.
	return func() func() {
		if s.subjectRebinding(subj) {
			return func() { http.Error(w, "subject rebind in progress", http.StatusServiceUnavailable) }
		}
		s.policyCommitMu.Lock()
		defer s.policyCommitMu.Unlock()
		effective := s.vaultValidationPolicy(subj)
		s.mu.Lock()
		defer s.mu.Unlock()
		if ticket != nil && (!s.subjectDrain.ownsVaultWrite(ticket) || r.Context().Err() != nil) {
			return func() { http.Error(w, "Vault write admission changed", http.StatusServiceUnavailable) }
		}
		if s.subjectRebindingLocked(subj) {
			return func() { http.Error(w, "subject rebind in progress", http.StatusServiceUnavailable) }
		}
		if !registered || !s.fenceMatchesLocked(subj, fence) {
			return func() { http.Error(w, "unknown subject", http.StatusNotFound) }
		}
		if inc := strings.TrimSpace(r.Header.Get(constants.EgressVaultIncarnationHeader)); inc != "" && inc != fence.RuntimeInstanceID {
			return func() { http.Error(w, "expectedIncarnation mismatch", http.StatusPreconditionFailed) }
		}
		if s.vaultSealedLocked(subj) {
			return func() {
				http.Error(w, "subject vault is sealed (paused); the bundle copy is already taken", http.StatusConflict)
			}
		}
		if recovery := s.vaultRecovery.Load(); recovery != nil {
			return func() {
				http.Error(w, "vault persistence recovery required: "+recovery.reason, http.StatusServiceUnavailable)
			}
		}
		store := s.vaultForLocked(subj, fence)
		if store == nil {
			return func() { http.Error(w, "unknown subject", http.StatusNotFound) }
		}
		if s.vaultSealedLocked(subj) {
			return func() {
				http.Error(w, "subject vault is sealed (paused); the bundle copy is already taken", http.StatusConflict)
			}
		}
		entry := s.vaults[subj]
		if entry.vaultStateUnknown {
			return func() { http.Error(w, "vault state is unknown; refusing mutation", http.StatusServiceUnavailable) }
		}
		if entry.fileMeta.version >= credentialvault.VaultFileVersion2 {
			return func() {
				http.Error(w, "v2 vault state is read-only until lineage-aware writes are supported", http.StatusConflict)
			}
		}
		retained := ticket != nil && entry.degraded != "" && !entry.vaultStateProtected && entry.fileMeta.version == credentialvault.VaultFileVersion && entry.fileMeta.revision > 0
		pol := effective

		var (
			candidate *credentialvault.MutationCandidate
			created   bool
			err       error
		)
		switch r.Method {
		case http.MethodPost:
			if retained {
				return func() { writeVaultRelayError(w, credentialvault.ErrExists) }
			}
			candidate, err = store.PrepareCreate(createReq, pol)
		case http.MethodPut:
			if s.patchRequiresRevisionLocked() && !replaceReq.hasCallerRevision() {
				return func() {
					http.Error(w, "credential-bound PATCH requires caller-supplied expectedRevision", http.StatusBadRequest)
				}
			}
			if retained {
				candidate, err = store.PrepareRetainedMutation(entry.fileMeta.revision, &replaceReq.ReplaceRequest, pol)
			} else {
				candidate, err = store.PrepareReplace(replaceReq.ReplaceRequest, pol)
			}
			created = candidate.Created()
		case http.MethodDelete:
			if retained {
				candidate, err = store.PrepareRetainedMutation(entry.fileMeta.revision, nil, pol)
			} else {
				candidate, err = store.PrepareDelete()
			}
			if errors.Is(err, credentialvault.ErrNotFound) {
				return s.vaultDeleteNotFoundResponseLocked(w, subj, fence)
			}
		}
		if err != nil {
			return func() { writeVaultRelayError(w, err) }
		}
		if ticket != nil {
			wait, code, err := s.stageVaultPublicationLocked(r.Context(), ticket, fence, store, candidate, vaultMutationAction(r.Method, created))
			if err != nil {
				candidate.Discard()
				return func() { http.Error(w, err.Error(), code) }
			}
			transferred = true
			return func() {
				ctx, cancel := context.WithTimeout(r.Context(), subjectLifecycleDeadline)
				defer cancel()
				select {
				case outcome := <-wait:
					if outcome.ok {
						writeVaultRelayWriteResponse(w, r, outcome.state, created)
						return
					}
				case <-ctx.Done():
				}
				http.Error(w, vaultProxyInstallationNotConfirmed, http.StatusServiceUnavailable)
			}
		}
		defer candidate.Discard()

		// Rendering is required before commit; an unresolvable credential is a
		// NACK before anything durable happens.
		if candidate.Exists() {
			if _, err = candidate.ActiveSnapshot(r.Context()); err != nil {
				return func() { http.Error(w, "credential vault candidate cannot be rendered", http.StatusBadRequest) }
			}
		}

		if s.vaultFiles == nil {
			// Memory-only (persistence disabled): direct commit.
			state, commitErr := store.CommitCandidate(candidate)
			if commitErr != nil {
				return func() { writeVaultRelayError(w, commitErr) }
			}
			logVaultCommitted(subj, vaultMutationAction(r.Method, created), state, 0)
			return s.vaultWriteResponseLocked(w, r, subj, fence, func() { writeVaultRelayWriteResponse(w, r, state, created) })
		}

		// Persistence enabled: encode the candidate — stamped with the owning
		// runtime fence — then run the commit protocol.
		var payload []byte
		if candidate.Exists() {
			full, fullErr := candidate.Full()
			if fullErr != nil {
				log.Errorf("subject %s: vault candidate read failed: %v", subj, fullErr)
				return func() { http.Error(w, "vault persistence failure", http.StatusInternalServerError) }
			}
			payload, err = credentialvault.EncodeVaultFile(fence.RuntimeInstanceID, fence.AttachmentID, full.Revision, credentialvault.VaultFileBody{
				Credentials: full.Credentials,
				Bindings:    full.Bindings,
			})
			if err != nil {
				log.Errorf("subject %s: vault file encode failed: %v", subj, err)
				return func() { http.Error(w, "vault persistence failure", http.StatusInternalServerError) }
			}
		}
		var state credentialvault.State
		err = s.persistVaultCandidateLocked(
			subj,
			func(fs vaultFileStore) (policy.FileMutationState, error) {
				if payload == nil {
					return fs.Delete()
				}
				return fs.SaveRaw(payload)
			},
			func() error {
				var commitErr error
				state, commitErr = store.CommitCandidate(candidate)
				return commitErr
			},
		)
		if err != nil {
			// Uncertain persist latched → 503; every other failure kept last-good
			// on both sides → retryable 500. Details stay in the log.
			log.Errorf("subject %s: vault relay write failed: %v", subj, err)
			status := http.StatusInternalServerError
			if recovery := s.vaultRecovery.Load(); recovery != nil {
				status = http.StatusServiceUnavailable
			}
			return func() { http.Error(w, "vault persistence failure", status) }
		}
		if r.Method == http.MethodDelete {
			logVaultCommitted(subj, "delete", credentialvault.State{}, 0)
			return s.vaultWriteResponseLocked(w, r, subj, fence, func() { w.WriteHeader(http.StatusNoContent) })
		}
		logVaultCommitted(subj, vaultMutationAction(r.Method, created), state, 0)
		return s.vaultWriteResponseLocked(w, r, subj, fence, func() { writeVaultRelayWriteResponse(w, r, state, created) })
	}()
}

// Capture the exact install while publishing the local mutation. Only the
// response callback waits, after releasing the commit locks.
func (s *fastSandboxPolicyServer) vaultWriteResponseLocked(w http.ResponseWriter, r *http.Request, subj subject.Subject, fence subject.Fencing, success func()) func() {
	d := s.subjectDrain
	if d == nil || !d.tlsAdmission {
		s.recordSubjectSnapshotLocked(subj, fence)
		return success
	}
	intent := s.enqueueSubjectSnapshotLocked(subj, fence, make(chan bool, 1))
	return func() {
		if s.awaitVaultWriteACK(r.Context(), intent) {
			success()
			return
		}
		http.Error(w, vaultProxyInstallationNotConfirmed, http.StatusServiceUnavailable)
	}
}

// A local tombstone is not proof of proxy cutover. Under the commit locks,
// require the ACK for this empty snapshot, not an older empty snapshot with
// the same digest: another install may have run in between.
func (s *fastSandboxPolicyServer) vaultDeleteNotFoundResponseLocked(w http.ResponseWriter, subj subject.Subject, fence subject.Fencing) func() {
	d := s.subjectDrain
	if d != nil && d.tlsAdmission && (!s.subjectSnapshotAcknowledgedLocked(subj, fence) || d.acked[subj].emptySnapshot != d.snapshots[subj]) {
		return func() { http.Error(w, vaultProxyInstallationNotConfirmed, http.StatusServiceUnavailable) }
	}
	return func() { http.Error(w, credentialvault.ErrNotFound.Error(), http.StatusNotFound) }
}

// writeVaultRelayWriteResponse maps the committed mutation onto the relay
// contract: POST → 201, PUT → 200 (201 when it created), DELETE → 204.
func writeVaultRelayWriteResponse(w http.ResponseWriter, r *http.Request, state credentialvault.State, created bool) {
	switch r.Method {
	case http.MethodPost:
		writeJSON(w, http.StatusCreated, state)
	case http.MethodPut:
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		writeJSON(w, status, state)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func vaultMutationAction(method string, created bool) string {
	switch method {
	case http.MethodPost:
		return "create"
	case http.MethodDelete:
		return "delete"
	default:
		if created {
			return "create"
		}
		return "replace"
	}
}

// logVaultCommitted emits a sanitized INFO audit log after a vault mutation
// commits. Only sanitized metadata (names, source types, hosts/paths, revisions)
// is logged; credential values never appear.
func logVaultCommitted(subj subject.Subject, action string, state credentialvault.State, stateRevision uint64) {
	if action == "delete" {
		if stateRevision > 0 {
			log.Infof("subject %s: vault committed (action=delete, stateRevision=%d)", subj, stateRevision)
		} else {
			log.Infof("subject %s: vault committed (action=delete)", subj)
		}
		return
	}
	creds := make([]string, 0, len(state.Credentials))
	for _, c := range state.Credentials {
		creds = append(creds, fmt.Sprintf("%s:%s", sanitizeAuditValue(c.Name), sanitizeAuditValue(c.SourceType)))
	}
	bindings := make([]string, 0, len(state.Bindings))
	for _, b := range state.Bindings {
		bindings = append(bindings, formatVaultBindingSummary(b))
	}
	if stateRevision > 0 {
		log.Infof("subject %s: vault committed (action=%s, revision=%d, stateRevision=%d, credentials=[%s], bindings=[%s])",
			subj, action, state.Revision, stateRevision, strings.Join(creds, ", "), strings.Join(bindings, ", "))
		return
	}
	log.Infof("subject %s: vault committed (action=%s, revision=%d, credentials=[%s], bindings=[%s])",
		subj, action, state.Revision, strings.Join(creds, ", "), strings.Join(bindings, ", "))
}

func formatVaultBindingSummary(b credentialvault.BindingMetadata) string {
	name := sanitizeAuditValue(b.Name)
	hosts := make([]string, len(b.Match.Hosts))
	for i, host := range b.Match.Hosts {
		hosts[i] = sanitizeAuditValue(host)
	}
	paths := make([]string, len(b.Match.Paths))
	for i, path := range b.Match.Paths {
		paths[i] = sanitizeAuditValue(path)
	}
	if len(hosts) == 1 && len(paths) == 1 {
		return fmt.Sprintf("%s(%s%s)", name, hosts[0], paths[0])
	}
	return fmt.Sprintf("%s(hosts=%s paths=%s)", name, strings.Join(hosts, ","), strings.Join(paths, ","))
}

func sanitizeAuditValue(value string) string {
	var b strings.Builder
	for i, r := range value {
		if r >= 0x20 && r != 0x7f && (r < 0x80 || r > 0x9f) && r != '\u2028' && r != '\u2029' {
			if b.Len() > 0 {
				b.WriteRune(r)
			}
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(value) + 8)
			b.WriteString(value[:i])
		}
		switch r {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r <= 0xff {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		}
	}
	if b.Len() == 0 {
		return value
	}
	return b.String()
}

// readRelayVault captures an independent inline result under the subject lock;
// sending it afterwards cannot delay lifecycle state changes.
func (s *fastSandboxPolicyServer) readRelayVault(r *http.Request, subj subject.Subject) (relayVaultRevision, int, string, error) {
	if s.subjectRebindingNow(subj) {
		return relayVaultRevision{}, http.StatusServiceUnavailable, "subject rebind in progress", nil
	}
	fence, registered := s.reg.Fence(subj)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subjectRebindingLocked(subj) {
		return relayVaultRevision{}, http.StatusServiceUnavailable, "subject rebind in progress", nil
	}
	if !registered || !s.fenceMatchesLocked(subj, fence) {
		return relayVaultRevision{}, http.StatusNotFound, "unknown subject", nil
	}
	if inc := strings.TrimSpace(r.Header.Get(constants.EgressVaultIncarnationHeader)); inc != "" && inc != fence.RuntimeInstanceID {
		return relayVaultRevision{}, http.StatusPreconditionFailed, "expectedIncarnation mismatch", nil
	}
	if s.vaultPublicationUnreadableLocked(subj) {
		return relayVaultRevision{}, http.StatusServiceUnavailable, "Vault publication is being confirmed", nil
	}
	if s.vaultSealedLocked(subj) {
		return relayVaultRevision{}, http.StatusConflict, "subject vault is sealed (paused); the bundle copy is already taken", nil
	}
	store := s.vaultForLocked(subj, fence)
	if store == nil {
		return relayVaultRevision{}, http.StatusNotFound, "unknown subject", nil
	}
	if s.vaultSealedLocked(subj) {
		return relayVaultRevision{}, http.StatusConflict, "subject vault is sealed (paused); the bundle copy is already taken", nil
	}
	if entry := s.vaults[subj]; entry.vaultStateUnknown {
		return relayVaultRevision{}, http.StatusServiceUnavailable, "vault state is unknown; refusing to treat it as absent", nil
	}
	full, err := store.Full()
	return relayVaultRevision{FullRevision: full, PatchRequiresExpectedRevision: s.patchRequiresRevisionLocked()}, 0, "", err
}

// vaultSealedLocked reports whether the subject's vault is sealed (paused);
// it never materializes an entry. Callers hold s.mu.
func (s *fastSandboxPolicyServer) vaultSealedLocked(subj subject.Subject) bool {
	e, ok := s.vaults[subj]
	return ok && e.sealed
}

// vaultValidationPolicy returns the policy a vault op validates against:
// the effective policy of an active subject, or the pending policy merged
// with the always overlay while denying (a barrier-held op must not depend
// on hook timing). Call BEFORE s.mu — it reads the registry.
func (s *fastSandboxPolicyServer) vaultValidationPolicy(subj subject.Subject) *policy.NetworkPolicy {
	effective := s.reg.EffectivePolicy(subj)
	if effective != nil {
		return effective
	}
	s.mu.Lock()
	pending := s.pendingPolicies[subj]
	s.mu.Unlock()
	if pending != nil {
		return s.reg.EffectiveOf(pending)
	}
	return nil
}

// writeVaultRelayError maps store errors onto the relay contract: revision
// conflicts are 412 (sidecar PreconditionFailed parity), unlike the sidecar
// PATCH mapper which keeps 409.
func writeVaultRelayError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, credentialvault.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, credentialvault.ErrExists):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, credentialvault.ErrRevisionConflict):
		http.Error(w, err.Error(), http.StatusPreconditionFailed)
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}
