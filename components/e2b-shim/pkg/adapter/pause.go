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
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
	"maps"
	"net/http"
	"time"
)

// DrainingAdmission must deny new requests and end all admitted transports before
// returning nil. Errors retain denial. It is supplied by the co-located router;
// MemoryAdmissionController deliberately cannot enable the native prototype.
type DrainingAdmission interface {
	AdmissionController
	CloseAndDrain(context.Context, string) error
}

// Validate object scope before using the prototype channel, including older
// servers where a missing proof route cannot be confused with a missing object.
func (h *Handler) pauseScopeStatus(id string, s *native.Sandbox, err error) int {
	if native.IsNotFound(err) {
		return http.StatusNotFound
	}
	if err != nil || s == nil || s.ID != id {
		return http.StatusServiceUnavailable
	}
	if !rules.DecodeSandboxOwnership(s.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog).Owned {
		return http.StatusNotFound
	}
	if s.Status.State == native.StateTerminated {
		return http.StatusNotFound
	}
	if s.CreatedAt.IsZero() || s.ExpiresAt == nil || s.ExpiresAt.IsZero() {
		return http.StatusServiceUnavailable
	}
	if !s.ExpiresAt.After(h.clock()) {
		return http.StatusNotFound
	}
	return 0
}
func (h *Handler) handlePause(w http.ResponseWriter, r *http.Request, start time.Time, reqID string) {
	id := r.PathValue("id")
	fail := func(st int, code string) {
		h.respondError(w, start, reqID, opPause, id, st, http.StatusText(st), code, st == 503)
	}
	if !isValidSandboxID(id) {
		fail(400, "invalid_sandbox_id")
		return
	}
	raw, st, _, code := h.readCreateBody(r.Body)
	if st != 0 {
		fail(st, code)
		return
	}
	if rules.ValidatePauseRequest(raw) != nil {
		fail(400, "invalid_pause_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.readinessTimeout)
	defer cancel()
	sbx, err := h.native.GetSandbox(ctx, id)
	if st = h.pauseScopeStatus(id, sbx, err); st != 0 {
		fail(st, "pause_state_unavailable")
		return
	}
	if sbx.Status.State != native.StateRunning && sbx.Status.State != native.StatePaused {
		fail(503, "pause_state_unavailable")
		return
	}
	proof, ok := h.native.(native.LifecyclePrototype)
	if !ok {
		fail(503, "native_prototype_unavailable")
		return
	}
	before, st := h.observePause(ctx, proof, id)
	if st != 0 {
		fail(st, "pause_observation_unavailable")
		return
	}
	if before.State != sbx.Status.State || !sbx.ExpiresAt.Equal(*before.ExpiresAt) || !sameReservedOwnership(sbx.Metadata, before.Ownership) {
		fail(503, "pause_observation_changed")
		return
	}
	if before.State != native.StateRunning && before.State != native.StatePaused {
		fail(503, "pause_state_unavailable")
		return
	}
	if before.State == native.StatePaused && !completePause(before) {
		fail(503, "pause_checkpoint_unavailable")
		return
	}
	if before.State == native.StateRunning {
		if before.DesiredState != "Running" || before.Released || before.CheckpointIdentity != nil {
			fail(503, "pause_state_unavailable")
			return
		}
		open, err := h.admission.IsOpen(ctx, id)
		if err != nil || !open {
			fail(503, "pause_readiness_unavailable")
			return
		}
	}
	// A real co-located drain completes BEFORE the sole native mutation. Every
	// failure from here keeps admission denied; no re-init, rollback or Open.
	if err := h.admission.(DrainingAdmission).CloseAndDrain(ctx, id); err != nil {
		fail(503, "admission_drain_failed")
		return
	}
	if before.State == native.StatePaused {
		after, st := h.observePause(ctx, proof, id)
		if st != 0 {
			fail(st, "pause_observation_unavailable")
			return
		}
		if ctx.Err() != nil || !samePauseIdentity(before, after) || before.Generation != after.Generation || !completePause(after) || *before.CheckpointIdentity != *after.CheckpointIdentity {
			fail(503, "pause_checkpoint_changed")
			return
		}
		fail(409, "sandbox_already_paused")
		return
	}
	if ctx.Err() != nil || !before.ExpiresAt.After(h.clock()) {
		fail(503, "pause_deadline_unconfirmed")
		return
	}
	fence := native.PauseFence{Namespace: before.Namespace, UID: before.UID, Generation: before.Generation}
	receipt, err := proof.PauseSandboxFenced(ctx, id, fence)
	if err != nil {
		// Prototype 404 can mean disabled capability, never infer absence from it.
		// Neither generic conflict, 412, lost response nor later Paused means False.
		if native.IsNotFound(err) {
			s, e := h.native.GetSandbox(ctx, id)
			if h.pauseScopeStatus(id, s, e) == http.StatusNotFound {
				fail(404, "sandbox_not_found")
				return
			}
		}
		fail(503, "pause_submission_unconfirmed")
		return
	}
	if receipt == nil || receipt.Protocol != native.LifecycleProtocol || receipt.SandboxID != id || receipt.Namespace != before.Namespace || receipt.UID != before.UID || receipt.PreGeneration != before.Generation || receipt.Generation <= before.Generation || receipt.Generation != before.Generation+1 {
		fail(503, "pause_receipt_unconfirmed")
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			fail(503, "pause_outcome_unconfirmed")
			return
		case <-timer.C:
		}
		after, st := h.observePause(ctx, proof, id)
		if st != 0 {
			fail(st, "pause_observation_unavailable")
			return
		}
		if !samePauseIdentity(before, after) || after.Generation != receipt.Generation || after.DesiredState != "Paused" {
			fail(503, "pause_operation_changed")
			return
		}
		switch after.State {
		case native.StatePaused:
			if !completePause(after) || ctx.Err() != nil {
				fail(503, "pause_checkpoint_unavailable")
				return
			}
			h.respondNoContent(w, start, reqID, opPause, id)
			return
		case native.StatePending, native.StateRunning, native.StatePausing:
			// The current generation can temporarily map Ready's old condition to
			// Pending after this exact accepted pause. This is read-only convergence
			// under the receipt, never permission to pause an initially Pending object.
			timer.Reset(h.readinessPollInterval)
		default:
			fail(503, "pause_state_unavailable")
			return
		}
	}
}

func (h *Handler) observePause(ctx context.Context, p native.LifecyclePrototype, id string) (*native.PauseObservation, int) {
	o, err := p.ObservePause(ctx, id)
	if err != nil {
		if native.IsNotFound(err) {
			sbx, e := h.native.GetSandbox(ctx, id)
			if h.pauseScopeStatus(id, sbx, e) == 404 {
				return nil, 404
			}
		}
		return nil, 503
	}
	if o == nil || o.Protocol != native.LifecycleProtocol || o.SandboxID != id || o.Namespace == "" || o.UID == "" || o.Generation < 1 {
		return nil, 503
	}
	if !rules.DecodeSandboxOwnership(o.Ownership, h.adapterID, h.hmacKeyVersion, h.catalog).Owned {
		return nil, 404
	}
	if o.State == native.StateTerminated {
		return nil, 404
	}
	if o.ExpiresAt == nil || o.ExpiresAt.IsZero() {
		return nil, 503
	}
	if !o.ExpiresAt.After(h.clock()) {
		return nil, 404
	}
	if o.Deleting {
		return nil, 503
	}
	return o, 0
}
func sameReservedOwnership(a, b map[string]string) bool {
	for _, k := range []string{rules.MetaKeyManaged, rules.MetaKeySchema, rules.MetaKeyAdapterID, rules.MetaKeyRevision, rules.MetaKeyHMACKeyVersion} {
		if a[k] != b[k] {
			return false
		}
	}
	return true
}
func samePauseIdentity(a, b *native.PauseObservation) bool {
	return a.SandboxID == b.SandboxID && a.Namespace == b.Namespace && a.UID == b.UID && a.ExpiresAt.Equal(*b.ExpiresAt) && maps.Equal(a.Ownership, b.Ownership)
}
func completePause(o *native.PauseObservation) bool {
	return o.State == native.StatePaused && o.DesiredState == "Paused" && !o.Deleting && o.Released && o.CheckpointIdentity != nil && *o.CheckpointIdentity != "" && !hasWhitespaceOrControl(*o.CheckpointIdentity)
}
