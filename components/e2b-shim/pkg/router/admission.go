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

package router

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

const (
	// ObservationTimeout bounds each fresh state/endpoint observation. Backend
	// implementations must honor context cancellation (the native client does).
	ObservationTimeout = 2 * time.Second
	// CloseTimeout bounds confirmation, independently of sandbox lifetime.
	CloseTimeout = 5 * time.Second
)

type stream struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type admission struct {
	closed   bool
	deadline time.Time
	streams  map[*stream]struct{}
	evidence adapter.AdmissionRecord
}

func (h *Handler) allowedLocked(id string) bool {
	a := h.admissions[id]
	return !h.stopping && (a == nil && !h.requireOpen || a != nil && !a.closed)
}

// begin registers BEFORE native lookup so Close fences both pending resolution
// and forwarding. No network work or waiting runs under mu.
func (h *Handler) begin(parent context.Context, id string, w http.ResponseWriter) (context.Context, context.CancelFunc, func(), bool) {
	ctx, cancel := context.WithCancel(parent)
	s := &stream{cancel: cancel, done: make(chan struct{})}
	h.mu.Lock()
	if !h.allowedLocked(id) || ctx.Err() != nil {
		h.mu.Unlock()
		cancel()
		return nil, nil, nil, false
	}
	a := h.admissions[id]
	if a == nil {
		a = &admission{streams: make(map[*stream]struct{})}
		h.admissions[id] = a
	}
	a.streams[s] = struct{}{}
	h.mu.Unlock()

	// Canceling an upstream context alone does not unblock a downstream write
	// or request-body read. Deadlines interrupt these too, including h2c streams.
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now())
		_ = controller.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	finish := func() {
		if !stop() {
			<-interrupted
		}
		cancel()
		h.mu.Lock()
		delete(a.streams, s)
		if len(a.streams) == 0 && h.admissions[id] == a && (h.requireOpen && a.closed || !h.requireOpen && !a.closed) {
			// Managed missing IDs are denied; legacy open entries need no record.
			delete(h.admissions, id)
		}
		close(s.done)
		h.mu.Unlock()
	}
	return ctx, cancel, finish, true
}

// observe bounds active-stream convergence after direct native deletion, pause,
// expiry, endpoint changes or observer failure. It never replays a request.
func (h *Handler) observe(ctx context.Context, cancel context.CancelFunc, id string, ep route) {
	timer := time.NewTimer(time.Until(ep.expires))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		if !time.Now().Before(ep.deadline) {
			h.Invalidate(id)
			cancel()
			return
		}
		// Do not keep forwarding past the last authoritative absolute deadline
		// while a native observer is unavailable or slow.
		readCtx, stop := context.WithDeadline(ctx, ep.deadline)
		next, status := h.readRoute(readCtx, id)
		stop()
		if ctx.Err() != nil {
			return
		}
		if status != 0 || next.target != ep.target || !maps.Equal(next.headers, ep.headers) || next.revision != ep.revision {
			h.Invalidate(id)
			cancel()
			return
		}
		ep = next
		h.mu.Lock()
		if a := h.admissions[id]; a != nil && !a.closed {
			a.deadline = ep.deadline
		}
		h.mu.Unlock()
		timer.Reset(time.Until(ep.expires))
	}
}

// Open requires caller-owned initialization/readiness evidence. It ALWAYS reads
// native state/expiry/routing afresh. This is not checkpoint/attempt fencing;
// pause/connect must establish continuity and serialize their own operations.
func (h *Handler) Open(ctx context.Context, rec adapter.AdmissionRecord) error {
	if !rec.Initialized {
		return adapter.ErrAdmissionUninitialized
	}
	if !rules.ValidSandboxID(rec.SandboxID) || rec.TemplateRevision == "" || rec.EnvdVersion == "" {
		return adapter.ErrInvalidAdmissionRecord
	}
	template, err := h.catalog.ResolveByRevision(rec.TemplateRevision)
	if err != nil || template.ExpectedEnvdVersion != rec.EnvdVersion {
		return adapter.ErrInvalidAdmissionRecord
	}
	h.mu.Lock()
	// Reclaim idle managed records after their last observed native lifetime.
	for id, a := range h.admissions {
		if h.requireOpen && len(a.streams) == 0 && !time.Now().Before(a.deadline) {
			delete(h.admissions, id)
			delete(h.cache, id)
		}
	}
	if h.stopping || ctx.Err() != nil {
		h.mu.Unlock()
		return errors.New("router: admission unavailable")
	}
	a := h.admissions[rec.SandboxID]
	if a != nil && len(a.streams) != 0 {
		h.mu.Unlock()
		return errors.New("router: forwarding still active")
	}
	if a == nil {
		a = &admission{streams: make(map[*stream]struct{})}
		h.admissions[rec.SandboxID] = a
	}
	a.closed = true // do not expose an old open while readiness is rechecked
	delete(h.cache, rec.SandboxID)
	h.epoch++
	epoch := h.epoch
	h.mu.Unlock()
	ep, status := h.readRoute(ctx, rec.SandboxID)
	if status != 0 || ep.revision != rec.TemplateRevision {
		return errors.New("router: admission unavailable")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping || epoch != h.epoch || ctx.Err() != nil || !time.Now().Before(ep.expires) {
		return errors.New("router: admission changed during open")
	}
	// A legacy request may have registered while native resolution ran.
	if a := h.admissions[rec.SandboxID]; a != nil && len(a.streams) != 0 {
		return errors.New("router: forwarding still active")
	}
	if identity := rec.NativeIdentity; identity != nil && (identity.Namespace == "" || identity.UID == "" || identity.Generation < 1 || identity.CreatedAt.IsZero() ||
		identity.AdapterID != h.adapterID || identity.HMACKeyVersion != h.keyVersion || !identity.ExpiresAt.Equal(ep.deadline)) {
		return adapter.ErrInvalidAdmissionRecord
	}
	h.admissions[rec.SandboxID] = &admission{deadline: ep.deadline, streams: make(map[*stream]struct{}), evidence: adapter.CloneAdmissionRecord(rec)}
	h.cache[rec.SandboxID] = ep
	return nil
}

// Close first denies new requests, cancels registered operations, then confirms
// local forwarding/observation has ended. Failure/timeout leaves admission denied.
// It does not prove guest command termination or physical resource reclamation.
func (h *Handler) Close(ctx context.Context, id string) error {
	return h.CloseAndDrain(ctx, id)
}

// CloseAndDrain is the structural capability used by co-located lifecycle
// handlers; the legacy MemoryAdmissionController intentionally lacks it.
func (h *Handler) CloseAndDrain(ctx context.Context, id string) error {
	if !rules.ValidSandboxID(id) {
		return adapter.ErrInvalidAdmissionRecord
	}
	h.mu.Lock()
	a := h.admissions[id]
	if a == nil {
		a = &admission{streams: make(map[*stream]struct{})}
		h.admissions[id] = a
	}
	a.closed = true
	a.evidence = adapter.AdmissionRecord{}
	delete(h.cache, id)
	h.epoch++
	streams := make([]*stream, 0, len(a.streams))
	for s := range a.streams {
		streams = append(streams, s)
	}
	if h.requireOpen && len(a.streams) == 0 {
		delete(h.admissions, id)
	}
	h.mu.Unlock()
	return waitStreams(ctx, streams)
}

func waitStreams(ctx context.Context, streams []*stream) error {
	for _, s := range streams {
		s.cancel()
	}
	ctx, cancel := context.WithTimeout(ctx, CloseTimeout)
	defer cancel()
	for _, s := range streams {
		select {
		case <-s.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// Shutdown is irreversible for this Handler, including concurrent Open calls.
func (h *Handler) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.stopping = true
	h.epoch++
	clear(h.cache)
	var streams []*stream
	for _, a := range h.admissions {
		a.closed = true
		for s := range a.streams {
			streams = append(streams, s)
		}
	}
	h.mu.Unlock()
	err := waitStreams(ctx, streams)
	h.transport.CloseIdleConnections()
	return err
}

func (h *Handler) IsOpen(ctx context.Context, id string) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if !rules.ValidSandboxID(id) {
		return false, adapter.ErrInvalidAdmissionRecord
	}
	h.mu.Lock()
	allowed := h.allowedLocked(id)
	h.mu.Unlock()
	if !allowed {
		return false, nil
	}
	// IsOpen is evidence for lifecycle callers, so do not use a cached state.
	_, status := h.readRoute(ctx, id)
	if status == http.StatusNotFound {
		return false, nil
	}
	if status != 0 {
		return false, errors.New("router: admission unavailable")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.allowedLocked(id), nil
}

// EnvdEvidence reads the same bounded-lifetime admission entry installed by
// trusted create/init Open. Closed, unknown, expired or restarted entries never
// yield a measured version. This method cannot open or allocate an entry.
func (h *Handler) EnvdEvidence(ctx context.Context, id string) (*adapter.AdmissionRecord, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.admissions[id]
	if h.stopping || a == nil || a.closed || a.evidence.NativeIdentity == nil || !time.Now().Before(a.deadline) {
		return nil, errors.New("router: init evidence unavailable")
	}
	copy := adapter.CloneAdmissionRecord(a.evidence)
	return &copy, nil
}
func (h *Handler) RetainEnvdEvidence(ctx context.Context, id string, f native.ExpirationFence, r *native.ExpirationReceipt) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.admissions[id]
	if h.stopping || a == nil || a.closed {
		return errors.New("router: admission closed")
	}
	next, err := adapter.RenewAdmissionEvidence(a.evidence, f, r)
	if err != nil {
		return err
	}
	a.evidence = next
	a.deadline = next.NativeIdentity.ExpiresAt
	return nil
}
