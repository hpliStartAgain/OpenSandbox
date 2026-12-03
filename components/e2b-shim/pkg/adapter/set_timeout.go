// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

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

func (h *Handler) handleSetTimeout(w http.ResponseWriter, r *http.Request, start time.Time, reqID string) {
	if !h.positiveTimeout {
		h.respondUnsupported(w, start, reqID, opSetTimeout)
		return
	}
	id := r.PathValue("id")
	fail := func(status int, message, code string) {
		h.respondError(w, start, reqID, opSetTimeout, id, status, message, code, status == 503)
	}
	if !isValidSandboxID(id) {
		fail(400, "invalid sandbox ID", "invalid_sandbox_id")
		return
	}
	if len(headerValuesIgnoreCase(r.Header, idempotencyKeyHeader)) != 0 {
		fail(400, "Idempotency-Key is not supported", "idempotency_key_unsupported")
		return
	}
	raw, status, message, code := h.readCreateBody(r.Body)
	if status != 0 {
		fail(status, message, code)
		return
	}
	// Validate syntax and the profile ceiling before any native query. Resolve
	// the instance's immutable revision below for its possibly tighter ceiling.
	policy := h.timeoutPolicy
	decision, err := rules.ValidateSetTimeoutRequest(raw, policy)
	if err != nil {
		if errors.Is(err, rules.ErrTimeoutZeroUnsupported) {
			fail(501, "zero timeout is unsupported", "zero_timeout_unsupported")
		} else {
			fail(400, "timeout must be an integer within the allowed positive range", "invalid_timeout")
		}
		return
	}
	deadline, err := rules.ComputeDeadline(start, decision.EffectiveSeconds)
	if err != nil {
		fail(400, "invalid timeout deadline", "invalid_timeout")
		return
	}
	// Native Python datetime preserves microseconds, not Go nanoseconds.
	// Normalize this fixed attempt deadline once; never move it forward.
	deadline = deadline.Truncate(time.Microsecond)
	// The start includes validation, serialization and all readiness work. A
	// concurrent call is rejected rather than queued with a refreshed time base.
	if !h.timeoutMu.TryLock() {
		fail(409, "another timeout attempt is in progress", "lifecycle_conflict")
		return
	}
	defer h.timeoutMu.Unlock()
	ctx, cancel := context.WithDeadline(r.Context(), start.Add(h.readinessTimeout))
	defer cancel()
	before, err := h.native.GetSandbox(ctx, id)
	if status := h.timeoutState(id, before, err); status != 0 {
		fail(status, "sandbox is unavailable for timeout mutation", "sandbox_unavailable")
		return
	}
	own := rules.DecodeSandboxOwnership(before.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
	if _, err := rules.ValidateSetTimeoutRequest(raw, own.Template.Timeout); err != nil {
		fail(400, "timeout exceeds the instance profile maximum", "invalid_timeout")
		return
	}
	ep, ok := h.timeoutReady(ctx, id)
	if !ok {
		fail(503, "authenticated sandbox readiness is unavailable", "sandbox_readiness_failed")
		return
	}
	prewrite, err := h.native.GetSandbox(ctx, id)
	if status := h.timeoutState(id, prewrite, err); status != 0 {
		fail(status, "sandbox changed before timeout mutation", "sandbox_unavailable")
		return
	}
	if !sameTimeoutIdentity(before, prewrite) || !before.ExpiresAt.Equal(*prewrite.ExpiresAt) {
		fail(409, "sandbox changed during timeout preparation", "lifecycle_conflict")
		return
	}
	// FSB persists int(timestamp()). Refuse a spent or subsecond-only deadline;
	// do not round it up, restart the attempt, or allocate another interval.
	persisted := deadline.Truncate(time.Second)
	if rules.ValidateFutureDeadline(persisted, h.clock()) != nil {
		fail(400, "timeout deadline elapsed during preparation", "timeout_deadline_elapsed")
		return
	}
	result, renewErr := h.native.RenewExpiration(ctx, id, deadline)
	// Always reconcile once, including a lost response. Matching storage cannot
	// turn an ambiguous mutation into a success receipt. Never replay/compensate.
	after, readErr := h.native.GetSandbox(ctx, id)
	if invalidate, ok := h.admission.(interface{ Invalidate(string) }); ok {
		invalidate.Invalidate(id)
	}
	if renewErr != nil {
		if native.ClassifyError(renewErr) == native.OutcomeDefiniteFailure {
			var ce *native.CallError
			if errors.As(renewErr, &ce) {
				switch ce.HTTPStatus {
				case 400, 404, 409:
					fail(ce.HTTPStatus, "native timeout mutation was rejected", "native_timeout_rejected")
					return
				}
			}
		}
		fail(503, "[timeout_outcome_ambiguous] Native renewal could have taken effect. Read the expiration before another attempt.", "timeout_outcome_ambiguous")
		return
	}
	if result == nil || !result.ExpiresAt.Equal(deadline) {
		fail(503, "[timeout_outcome_ambiguous] The native receipt did not confirm the requested deadline. Read the expiration before another attempt.", "timeout_outcome_ambiguous")
		return
	}
	// Only a precise successful receipt allows Pending read convergence. Both
	// the original request budget and the fixed persisted expiry keep running.
	reconcileCtx, stop := context.WithDeadline(ctx, persisted)
	defer stop()
	unconfirmed := func(status int) {
		h.respondError(w, start, reqID, opSetTimeout, id, status,
			"[timeout_applied_state_unconfirmed] Native renewal was accepted. Read the expiration and instance state before another attempt.",
			"timeout_applied_state_unconfirmed", true)
	}
	if _, status := h.timeoutAfterRenew(reconcileCtx, before, after, readErr, persisted); status != 0 {
		unconfirmed(status)
		return
	}
	for {
		finalEP, ok := h.timeoutReady(reconcileCtx, id)
		if !ok || !sameTimeoutEndpoint(ep, finalEP) {
			unconfirmed(503)
			return
		}
		final, err := h.native.GetSandbox(reconcileCtx, id)
		pending := err == nil && final != nil && final.Status.State == native.StatePending
		if _, status := h.timeoutAfterRenew(reconcileCtx, before, final, err, persisted); status != 0 {
			unconfirmed(status)
			return
		}
		if !pending {
			break
		}
		// A final GET that converged after these probes invalidates their order.
		// Re-prove endpoint/envd/admission, then obtain another Running GET.
	}
	// This confirms observed persistence, not atomic Running/identity fencing.
	// Public native REST cannot exclude unobserved administrator interleavings.
	h.respondNoContent(w, start, reqID, opSetTimeout, id)
}

// timeoutAfterRenew is read-only and must only be called after the one
// successful receipt exactly matches this attempt's immutable deadline.
func (h *Handler) timeoutAfterRenew(ctx context.Context, before, observed *native.Sandbox, err error, persisted time.Time) (*native.Sandbox, int) {
	for {
		if ctx.Err() != nil {
			return nil, 503
		}
		if err == nil && observed != nil && observed.Status.State == native.StatePending {
			// Pending before a mutation remains indeterminate. Here only the same
			// object/scope/revision/Ready transition with the exact persisted value
			// may wait. A changed or missing field is never repaired by polling.
			if before.Status.LastTransitionAt == nil || before.Status.LastTransitionAt.IsZero() || !sameTimeoutObject(before, observed) || observed.ExpiresAt == nil || !observed.ExpiresAt.Equal(persisted) {
				return nil, 409
			}
			if !persisted.After(h.clock()) {
				return nil, 409
			}
			timer := time.NewTimer(h.readinessPollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 503
			case <-timer.C:
			}
			observed, err = h.native.GetSandbox(ctx, before.ID)
			continue
		}
		if status := h.timeoutState(before.ID, observed, err); status != 0 {
			return nil, status
		}
		if !sameTimeoutIdentity(before, observed) || !observed.ExpiresAt.Equal(persisted) {
			return nil, 409
		}
		return observed, 0
	}
}

func (h *Handler) timeoutState(id string, s *native.Sandbox, err error) int {
	if native.IsNotFound(err) {
		return 404
	}
	if err != nil || s == nil || s.ID != id {
		return 503
	}
	if !rules.DecodeSandboxOwnership(s.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog).Owned {
		return 404
	}
	switch s.Status.State {
	case native.StateTerminated:
		return 404
	case native.StatePaused, native.StatePausing, native.StateResuming:
		return 409
	case native.StateRunning:
	default:
		// Pending can hide unknown runtime observations; Stopping can mean draining
		// without termination evidence. Neither string proves a known transition.
		return 503
	}
	if s.CreatedAt.IsZero() || s.CreatedAt.After(h.clock()) || s.ExpiresAt == nil || !s.ExpiresAt.After(s.CreatedAt) {
		return 503
	}
	if !s.ExpiresAt.After(h.clock()) {
		return 409
	}
	return 0
}

func (h *Handler) timeoutReady(ctx context.Context, id string) (*native.Endpoint, bool) {
	open, err := h.admission.IsOpen(ctx, id)
	if err != nil || !open {
		return nil, false
	}
	token, err := h.tokenDeriver.Derive(id)
	if err != nil {
		return nil, false
	}
	ep, err := h.native.GetEndpoint(ctx, id, EnvdPort)
	if err != nil || !h.timeoutReadiness.authenticated(ctx, ep, token) {
		return nil, false
	}
	open, err = h.admission.IsOpen(ctx, id)
	return ep, err == nil && open
}

func sameTimeoutIdentity(a, b *native.Sandbox) bool {
	return sameTimeoutObject(a, b) && a.Status.RawState == b.Status.RawState && a.Status.Reason == b.Status.Reason
}

func sameTimeoutObject(a, b *native.Sandbox) bool {
	if a == nil || b == nil || a.ID != b.ID || !a.CreatedAt.Equal(b.CreatedAt) || !maps.Equal(a.Metadata, b.Metadata) || !maps.Equal(a.Extensions, b.Extensions) {
		return false
	}
	if a.Status.LastTransitionAt == nil || b.Status.LastTransitionAt == nil {
		return a.Status.LastTransitionAt == b.Status.LastTransitionAt
	}
	return a.Status.LastTransitionAt.Equal(*b.Status.LastTransitionAt)
}

func sameTimeoutEndpoint(a, b *native.Endpoint) bool {
	return a != nil && b != nil && a.URL == b.URL && maps.Equal(a.Headers, b.Headers)
}
