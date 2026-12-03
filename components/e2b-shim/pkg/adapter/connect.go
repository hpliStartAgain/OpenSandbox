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

package adapter

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

// EnvdProbe authenticates an existing daemon with its original token. It MUST
// NOT initialize, restart or mutate the guest. The production initializer's
// Probe performs authenticated and unauthenticated read-only requests.
type EnvdProbe interface {
	Probe(context.Context, EnvdInitRequest) (*EnvdInitResult, error)
}

type expirationExtender interface {
	ExtendExpirationFenced(context.Context, string, native.ExpirationFence) (*native.ExpirationReceipt, error)
}

type pauseObserver interface {
	ObservePause(context.Context, string) (*native.PauseObservation, error)
}

// serializeLifecycle orders connect confirmation with same-process pause/delete.
// It holds no persistent instance state, does not
// serialize different IDs, and does not fence administrators or other replicas.
// NativePrototype is restricted to one co-located serve process.
func (h *Handler) serializeLifecycle(op string, next func(http.ResponseWriter, *http.Request, time.Time, string)) func(http.ResponseWriter, *http.Request, time.Time, string) {
	return func(w http.ResponseWriter, r *http.Request, start time.Time, reqID string) {
		id := r.PathValue("id")
		if !h.nativePrototype || !isValidSandboxID(id) {
			next(w, r, start, reqID)
			return
		}
		if _, busy := h.lifecycleBusy.LoadOrStore(id, struct{}{}); busy {
			status := http.StatusServiceUnavailable
			if op == opConnect {
				status = http.StatusConflict
			}
			h.respondError(w, start, reqID, op, id, status, http.StatusText(status), "lifecycle_in_progress", status == 503)
			return
		}
		defer h.lifecycleBusy.Delete(id)
		next(w, r, start, reqID)
	}
}

func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request, start time.Time, reqID string) {
	id := r.PathValue("id")
	fail := func(status int, code string) {
		h.respondError(w, start, reqID, opConnect, id, status, http.StatusText(status), code, status == 503)
	}
	if !isValidSandboxID(id) {
		fail(400, "invalid_sandbox_id")
		return
	}
	raw, status, _, code := h.readCreateBody(r.Body)
	if status != 0 {
		fail(status, code)
		return
	}
	// Reject malformed/nonpositive inputs before any native observation. The
	// actual immutable revision below supplies the effective per-template max.
	if _, err := rules.ValidateConnectTimeout(raw, h.connectTimeout); err != nil {
		fail(400, "invalid_connect_request")
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), start.Add(h.readinessTimeout))
	defer cancel()
	sbx, err := h.native.GetSandbox(ctx, id)
	if status := h.pauseScopeStatus(id, sbx, err); status != 0 {
		fail(status, "connect_scope_unavailable")
		return
	}
	own := rules.DecodeSandboxOwnership(sbx.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
	seconds, err := rules.ValidateConnectTimeout(raw, own.Template.Timeout)
	if err != nil {
		fail(400, "invalid_timeout")
		return
	}
	target, err := rules.ComputeDeadline(start, seconds)
	if err != nil || !target.After(h.clock()) {
		fail(400, "connect_deadline_elapsed")
		return
	}
	switch sbx.Status.State {
	case native.StatePending, native.StatePausing, native.StateResuming:
		fail(409, "sandbox_transitioning")
		return
	case native.StateRunning:
	default:
		fail(503, "connect_state_unavailable")
		return
	}
	observer, ok := h.native.(pauseObserver)
	probe, probeOK := h.initializer.(EnvdProbe)
	if !ok || !probeOK {
		fail(503, "connect_proof_unavailable")
		return
	}
	before, err := observer.ObservePause(ctx, id)
	if status := h.connectObservationStatus(before, err); status != 0 {
		fail(status, "connect_proof_unavailable")
		return
	}
	if !h.validConnectObservation(id, before, err, sbx) {
		// A proof-route 404 on an older server is a capability gap, not absence.
		fail(503, "connect_proof_unavailable")
		return
	}
	evidence, ok := h.admission.(EnvdEvidenceAdmission)
	if !ok {
		fail(503, "init_evidence_unavailable")
		return
	}
	trusted, err := evidence.EnvdEvidence(ctx, id)
	if err != nil || !h.matchesInitEvidence(trusted, before, sbx, own.Revision, own.Template.ExpectedEnvdVersion) {
		fail(503, "init_evidence_unavailable")
		return
	}
	measuredVersion := trusted.EnvdVersion
	needsExtension := target.After(*before.ExpiresAt)
	if needsExtension {
		if _, ok := h.native.(expirationExtender); !ok {
			fail(503, "conditional_renew_unavailable")
			return
		}
		// The native v2 wire requires a fixed future whole-second timestamp.
		// Never round upward or move the attempt start after a slow preflight.
		target = target.UTC().Truncate(time.Second)
		if !target.After(h.clock()) {
			fail(400, "connect_deadline_elapsed")
			return
		}
		if !target.After(*before.ExpiresAt) {
			fail(503, "conditional_renew_precision_unavailable")
			return
		}
	}
	token, err := h.tokenDeriver.Derive(id)
	if err != nil {
		fail(503, "token_derivation_failed")
		return
	}
	ep, err := h.native.GetEndpoint(ctx, id, EnvdPort)
	if err != nil || ep == nil || ep.URL == "" {
		h.closeConnectAdmission(id)
		fail(503, "endpoint_unavailable")
		return
	}
	result, err := probe.Probe(ctx, EnvdInitRequest{SandboxID: id, AccessToken: token, DefaultUser: own.Template.DefaultUser,
		ExpectedEnvdVersion: own.Template.ExpectedEnvdVersion, Endpoint: ep})
	if err != nil || result == nil {
		h.closeConnectAdmission(id)
		fail(503, "envd_authentication_unavailable")
		return
	}
	// A fresh process cannot distinguish unknown admission from a prior failed
	// pause/delete/drain across restart. Connect never clears a closed fence.
	after, err := observer.ObservePause(ctx, id)
	if !h.sameConnectObservation(before, after, err) {
		h.closeConnectAdmission(id)
		fail(503, "connect_state_changed")
		return
	}
	open, err := h.admission.IsOpen(ctx, id)
	if err != nil || !open {
		fail(503, "admission_closed_or_unknown")
		return
	}
	if needsExtension {
		renewed, err := h.extendConnectExpiration(ctx, id, observer, before, target)
		if err != nil {
			h.closeConnectAdmission(id)
			fail(503, "conditional_renew_uncertain")
			return
		}
		before = renewed
		// The expiration CAS advances native generation. Re-resolve and probe
		// rather than retaining pre-write routing/authentication evidence.
		ep, err = h.native.GetEndpoint(ctx, id, EnvdPort)
		if err != nil || ep == nil || ep.URL == "" {
			h.closeConnectAdmission(id)
			fail(503, "endpoint_unavailable")
			return
		}
		result, err = probe.Probe(ctx, EnvdInitRequest{SandboxID: id, AccessToken: token, DefaultUser: own.Template.DefaultUser,
			ExpectedEnvdVersion: own.Template.ExpectedEnvdVersion, Endpoint: ep})
		if err != nil || result == nil {
			h.closeConnectAdmission(id)
			fail(503, "envd_authentication_unavailable")
			return
		}
	}
	final, err := observer.ObservePause(ctx, id)
	fresh, epErr := h.native.GetEndpoint(ctx, id, EnvdPort)
	if !h.sameConnectObservation(before, final, err) || epErr != nil || fresh == nil || fresh.URL != ep.URL ||
		!maps.Equal(fresh.Headers, ep.Headers) || ctx.Err() != nil || !target.After(h.clock()) {
		// Close also fences an already-open session if its proof changed.
		h.closeConnectAdmission(id)
		fail(503, "connect_state_changed")
		return
	}
	// Confirm again after the native/endpoint reads so a concurrent Close wins
	// before this observation. This is a point-in-time confirmation, not a lease
	// against any later administrative close or native mutation.
	if open, err := h.admission.IsOpen(ctx, id); err != nil || !open || ctx.Err() != nil {
		fail(503, "admission_closed_or_unknown")
		return
	}
	h.respondJSON(w, 200, reqID, false, createSandboxResponse{TemplateID: own.Template.TemplateID, SandboxID: id, ClientID: h.adapterID,
		EnvdVersion: measuredVersion, EnvdAccessToken: token, Domain: h.domain})
	h.logRequest(start, reqID, opConnect, "success", 200, id, "")
}

func (h *Handler) validConnectObservation(id string, o *native.PauseObservation, err error, s *native.Sandbox) bool {
	if err != nil || o == nil || o.Protocol != native.LifecycleProtocol || o.SandboxID != id || o.Namespace == "" || o.UID == "" || o.Generation < 1 ||
		o.Deleting || o.Released || o.CheckpointIdentity != nil || o.State != native.StateRunning || o.DesiredState != "Running" ||
		o.ExpiresAt == nil || !o.ExpiresAt.After(h.clock()) || s.ExpiresAt == nil || !o.ExpiresAt.Equal(*s.ExpiresAt) {
		return false
	}
	return rules.DecodeSandboxOwnership(o.Ownership, h.adapterID, h.hmacKeyVersion, h.catalog).Owned &&
		o.Ownership[rules.MetaKeyRevision] == s.Metadata[rules.MetaKeyRevision]
}
func (h *Handler) sameConnectObservation(a, b *native.PauseObservation, err error) bool {
	return err == nil && b != nil && a.Protocol == b.Protocol && a.SandboxID == b.SandboxID && a.Namespace == b.Namespace && a.UID == b.UID &&
		a.Generation == b.Generation && !b.Deleting && !b.Released && b.CheckpointIdentity == nil && b.State == native.StateRunning &&
		b.DesiredState == "Running" && b.ExpiresAt != nil && a.ExpiresAt.Equal(*b.ExpiresAt) && b.ExpiresAt.After(h.clock()) && maps.Equal(a.Ownership, b.Ownership)
}

func (h *Handler) connectObservationStatus(o *native.PauseObservation, err error) int {
	if err != nil || o == nil || o.Protocol != native.LifecycleProtocol || o.UID == "" || o.Namespace == "" || o.Generation < 1 {
		return 503
	}
	if !rules.DecodeSandboxOwnership(o.Ownership, h.adapterID, h.hmacKeyVersion, h.catalog).Owned {
		return 404
	}
	if o.State == native.StateTerminated || o.ExpiresAt != nil && !o.ExpiresAt.After(h.clock()) {
		return 404
	}
	if o.Deleting {
		return 409
	}
	switch o.State {
	case native.StatePending, native.StatePausing, native.StateResuming:
		return 409
	case native.StateRunning:
		return 0
	default:
		return 503
	}
}

func (h *Handler) closeConnectAdmission(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), h.cleanupTimeout)
	defer cancel()
	_ = h.admission.Close(ctx, id)
}

// extendConnectExpiration never retries a mutation or promotes an uncertain
// response to success. A bounded read-only reconciliation is retained on error.
func (h *Handler) extendConnectExpiration(ctx context.Context, id string, observer pauseObserver, before *native.PauseObservation, target time.Time) (*native.PauseObservation, error) {
	extender := h.native.(expirationExtender)
	fence := native.ExpirationFence{PauseFence: native.PauseFence{Namespace: before.Namespace, UID: before.UID, Generation: before.Generation},
		ExpectedExpiresAt: *before.ExpiresAt, ExpiresAt: target}
	receipt, err := extender.ExtendExpirationFenced(ctx, id, fence)
	if err != nil || receipt == nil || receipt.Protocol != native.ExpirationProtocol || receipt.SandboxID != id ||
		receipt.Namespace != before.Namespace || receipt.UID != before.UID || receipt.PreGeneration != before.Generation ||
		receipt.Generation <= before.Generation || receipt.Generation != before.Generation+1 || (receipt.State != native.StateRunning && receipt.State != native.StatePending) ||
		!receipt.PreviousExpiresAt.Equal(*before.ExpiresAt) || !receipt.ExpiresAt.Equal(target) || receipt.CheckpointIdentity != nil {
		reconcile, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.cleanupTimeout)
		defer cancel()
		_, _ = observer.ObservePause(reconcile, id)
		return nil, errors.New("adapter: conditional expiration receipt unavailable")
	}
	expected := *before
	expected.Generation = receipt.Generation
	expiry := receipt.ExpiresAt
	expected.ExpiresAt = &expiry
	var latest *native.PauseObservation
	for {
		latest, err = observer.ObservePause(ctx, id)
		if h.sameConnectObservation(&expected, latest, err) {
			break
		}
		// Only a confirmed receipt permits bounded Pending convergence. Every
		// observation must retain the exact CAS postimage; unknown/failure or
		// another mutation is never treated as a transient readiness delay.
		if err != nil || latest == nil || latest.State != native.StatePending {
			return nil, errors.New("adapter: conditional expiration state changed")
		}
		projected := *latest
		projected.State = native.StateRunning
		if !h.sameConnectObservation(&expected, &projected, nil) {
			return nil, errors.New("adapter: conditional expiration state changed")
		}
		timer := time.NewTimer(h.readinessPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	evidence, ok := h.admission.(EnvdEvidenceAdmission)
	if !ok {
		return nil, errors.New("adapter: init evidence unavailable")
	}
	if err := evidence.RetainEnvdEvidence(ctx, id, fence, receipt); err != nil {
		return nil, err
	}
	return latest, nil
}
