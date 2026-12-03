// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package adapter

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

type sandboxInfoResponse struct {
	TemplateID  string            `json:"templateID"`
	SandboxID   string            `json:"sandboxID"`
	ClientID    string            `json:"clientID"`
	StartedAt   time.Time         `json:"startedAt"`
	EndAt       time.Time         `json:"endAt"`
	EnvdVersion string            `json:"envdVersion"`
	CPUCount    int               `json:"cpuCount"`
	MemoryMB    int               `json:"memoryMB"`
	DiskSizeMB  int64             `json:"diskSizeMB"`
	State       string            `json:"state"`
	Metadata    map[string]string `json:"metadata"`
	Domain      string            `json:"domain,omitempty"`
}

func (h *Handler) handleInfo(w http.ResponseWriter, r *http.Request, start time.Time, reqID string) {
	if h.info == nil {
		h.respondUnsupported(w, start, reqID, opGetInfo)
		return
	}
	id := r.PathValue("id")
	fail := func(status int, msg, code string) {
		h.respondError(w, start, reqID, opGetInfo, id, status, msg, code, false)
	}
	if !isValidSandboxID(id) {
		fail(400, "invalid sandbox ID", "invalid_sandbox_id")
		return
	}
	// No list, template lookup, mutation, refresh/init or data-plane admission open.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	s, err := h.native.GetSandbox(ctx, id)
	if native.IsNotFound(err) {
		fail(404, "sandbox not found", "sandbox_not_found")
		return
	}
	if err != nil || s == nil || s.ID != id {
		fail(503, "native backend unavailable", "backend_unavailable")
		return
	}
	own := rules.DecodeSandboxOwnership(s.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
	if !own.Owned {
		fail(404, "sandbox not found", "sandbox_not_found")
		return
	}
	switch s.Status.State {
	case native.StateTerminated:
		fail(404, "sandbox not found", "sandbox_not_found")
		return
	case native.StatePending, native.StatePausing, native.StateResuming:
		fail(409, "sandbox lifecycle transition", "lifecycle_conflict")
		return
	case native.StatePaused:
		// Native GET has no UID/reset epoch or checkpoint-bound evidence. A signed
		// historical receipt cannot prove that an administrator's paused object is
		// still the initialized incarnation. Never wake it to repair that evidence.
		fail(501, "paused info lacks incarnation-bound evidence in this native profile", "info_paused_unavailable")
		return
	case native.StateRunning:
	default:
		fail(503, "sandbox state is indeterminate or failed", "sandbox_indeterminate")
		return
	}
	if s.CreatedAt.IsZero() || s.CreatedAt.After(h.clock()) || s.ExpiresAt == nil || !s.ExpiresAt.After(h.clock()) || !s.ExpiresAt.After(s.CreatedAt) {
		fail(503, "sandbox deadline or creation time is indeterminate", "sandbox_indeterminate")
		return
	}
	if s.Metadata[infoMetadataPrefix+"n"] == "" {
		fail(501, "instance info evidence is not provisioned", "info_evidence_unavailable")
		return
	}
	evidence, err := h.info.verify(s, own.Revision, h.clock())
	if err != nil {
		fail(503, "instance info evidence verification failed", "info_evidence_invalid")
		return
	}
	open, err := h.admission.IsOpen(ctx, id)
	if err != nil {
		fail(503, "sandbox admission is indeterminate", "admission_unavailable")
		return
	}
	if !open {
		fail(409, "sandbox admission is not ready", "sandbox_not_ready")
		return
	}
	token, err := h.tokenDeriver.Derive(id)
	if err != nil {
		fail(503, "sandbox readiness verification failed", "sandbox_readiness_failed")
		return
	}
	ep, err := h.native.GetEndpoint(ctx, id, EnvdPort)
	if err != nil || !h.info.authenticated(ctx, ep, token) {
		fail(503, "sandbox readiness verification failed", "sandbox_readiness_failed")
		return
	}
	// Reconcile native termination, pause, expiry or evidence changes observed
	// during the probes. This is an observation, not a fence on administrators.
	after, err := h.native.GetSandbox(ctx, id)
	if native.IsNotFound(err) || (err == nil && after != nil && after.Status.State == native.StateTerminated) {
		fail(404, "sandbox not found", "sandbox_not_found")
		return
	}
	if err != nil || after == nil || after.ID != id {
		fail(503, "native backend unavailable", "backend_unavailable")
		return
	}
	finalOwn := rules.DecodeSandboxOwnership(after.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
	if !finalOwn.Owned {
		fail(404, "sandbox not found", "sandbox_not_found")
		return
	}
	if after.Status.State == native.StatePending || after.Status.State == native.StatePausing || after.Status.State == native.StateResuming {
		fail(409, "sandbox lifecycle transition", "lifecycle_conflict")
		return
	}
	if after.Status.State != native.StateRunning || finalOwn.Revision != own.Revision || after.ExpiresAt == nil || !after.ExpiresAt.After(h.clock()) {
		fail(503, "sandbox changed during readiness verification", "sandbox_indeterminate")
		return
	}
	final, err := h.info.verify(after, finalOwn.Revision, h.clock())
	if err != nil || final != evidence {
		fail(503, "instance info evidence verification failed", "info_evidence_invalid")
		return
	}
	open, err = h.admission.IsOpen(ctx, id)
	if err != nil {
		fail(503, "sandbox admission is indeterminate", "admission_unavailable")
		return
	}
	if !open {
		fail(409, "sandbox admission is not ready", "sandbox_not_ready")
		return
	}
	f := evidence.Facts
	h.respondJSON(w, 200, reqID, false, sandboxInfoResponse{
		TemplateID: own.Template.TemplateID, SandboxID: id, ClientID: h.adapterID, StartedAt: after.CreatedAt, EndAt: *after.ExpiresAt,
		EnvdVersion: f.EnvdVersion, CPUCount: f.CPUCount, MemoryMB: f.MemoryMiB, DiskSizeMB: f.DiskBytes / (1 << 20), State: "running", Metadata: finalOwn.UserMetadata, Domain: h.domain,
	})
	h.logRequest(start, reqID, opGetInfo, "success", 200, id, "")
}

// authenticated uses only the existing authenticated metrics endpoint. It
// checks both possession and rejection without credentials; never calls init.
// The actual version comes from the signed initialization receipt, not this
// metrics response (the pinned metrics handler does not return a version).
func (v *InfoVerifier) authenticated(ctx context.Context, ep *native.Endpoint, token string) bool {
	if ep == nil || token == "" {
		return false
	}
	u, err := url.Parse(ep.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/metrics"
	if u.RawPath != "" {
		u.RawPath = strings.TrimRight(u.RawPath, "/") + "/metrics"
	}
	for _, auth := range []bool{true, false} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return false
		}
		for k, val := range ep.Headers {
			if strings.EqualFold(k, "Host") {
				req.Host = val
			} else {
				req.Header.Set(k, val)
			}
		}
		req.Header.Del("X-Access-Token")
		if auth {
			req.Header.Set("X-Access-Token", token)
		}
		res, err := v.client.Do(req)
		if err != nil {
			return false
		}
		_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4097))
		res.Body.Close()
		want := http.StatusUnauthorized
		if auth {
			want = http.StatusOK
		}
		if err != nil || res.StatusCode != want {
			return false
		}
	}
	return true
}
