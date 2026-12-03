// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

const listNativePin = "48b0ead2a0d2648ba22c877383e95a00c0b3648a"

// This external, protected deployment assertion is required because the pinned
// native reader treats an absent CRD as []. It is not a sandbox inventory, and
// cannot establish linearizable CRD availability during its validity window.
type listReadiness struct {
	Schema       string    `json:"schema"`
	NativeAPIURL string    `json:"native_api_url"`
	NativeCommit string    `json:"native_commit"`
	AdapterID    string    `json:"adapter_id"`
	ObservedAt   time.Time `json:"observed_at"`
	ValidUntil   time.Time `json:"valid_until"`
	CRDReady     bool      `json:"crd_ready"`
}

func (h *Handler) listBackendReady() bool {
	f, err := openListReadiness(h.listReadinessPath)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return false
	}
	var receipt listReadiness
	if decodeInfoJSON(f, &receipt) != nil {
		return false
	}
	now := h.clock()
	return receipt.Schema == "e16-native-list-readiness-v1" && receipt.NativeAPIURL == h.listNativeURL && receipt.NativeCommit == listNativePin && receipt.AdapterID == h.adapterID && receipt.CRDReady && !receipt.ObservedAt.IsZero() && !receipt.ObservedAt.After(now) && receipt.ValidUntil.After(now) && receipt.ValidUntil.After(receipt.ObservedAt) && receipt.ValidUntil.Sub(receipt.ObservedAt) <= 5*time.Minute
}

type listQuery struct {
	nextToken string
	limit     int
	ascending bool
	states    map[string]bool
	metadata  map[string]string
	template  string
	after     time.Time
}

func parseListQuery(raw string) (listQuery, int, string) {
	out := listQuery{limit: 100, states: map[string]bool{"running": true, "paused": true}, metadata: map[string]string{}}
	bad := func() (listQuery, int, string) { return out, 400, "invalid_list_query" }
	if len(raw) > 16384 {
		return bad()
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return bad()
	}
	for k, v := range q {
		if len(v) != 1 || v[0] == "" {
			return bad()
		}
		switch k {
		case "limit", "state", "metadata", "order", "startedAfter", "template":
		case "nextToken":
			out.nextToken = v[0]
		default:
			return out, 400, "unsupported_list_query"
		}
	}
	if s := q.Get("limit"); s != "" {
		if strings.Trim(s, "0123456789") != "" {
			return bad()
		}
		out.limit, err = strconv.Atoi(s)
		if err != nil || out.limit < 1 || out.limit > 200 {
			return bad()
		}
	}
	if s := q.Get("order"); s != "" {
		if s != "asc" && s != "desc" {
			return bad()
		}
		out.ascending = s == "asc"
	}
	if s := q.Get("state"); s != "" {
		out.states = map[string]bool{}
		for _, v := range strings.Split(s, ",") {
			if (v != "running" && v != "paused") || out.states[v] {
				return bad()
			}
			out.states[v] = true
		}
	}
	if s := q.Get("startedAfter"); s != "" {
		out.after, err = time.Parse(time.RFC3339Nano, s)
		out.after = out.after.UTC()
		if err != nil {
			return bad()
		}
	}
	out.template = q.Get("template")
	if s := q.Get("metadata"); s != "" {
		values, err := url.ParseQuery(s)
		if err != nil {
			return bad()
		}
		// The pinned paginator quotes each key/value before its inner urlencode.
		for k, v := range values {
			if len(v) != 1 {
				return bad()
			}
			key, e1 := url.PathUnescape(k)
			value, e2 := url.PathUnescape(v[0])
			if e1 != nil || e2 != nil || rules.ValidateMetadataKey(key) != nil || rules.ValidateLabelValue(value) != nil {
				return bad()
			}
			if _, exists := out.metadata[key]; exists {
				return bad()
			}
			out.metadata[key] = value
		}
	}
	return out, 0, ""
}
func (h *Handler) handleList(w http.ResponseWriter, r *http.Request, start time.Time, reqID string) {
	if h.listReadinessPath == "" || h.info == nil {
		h.respondUnsupported(w, start, reqID, opList)
		return
	}
	fail := func(status int, code string) { h.respondError(w, start, reqID, opList, "", status, code, code, false) }
	if !h.listInFlight.CompareAndSwap(false, true) {
		fail(503, "list_busy")
		return
	}
	defer h.listInFlight.Store(false)
	query, status, code := parseListQuery(r.URL.RawQuery)
	if status != 0 {
		fail(status, code)
		return
	}
	if h.listAliases[query.template] {
		fail(501, "list_template_alias_unsupported")
		return
	}
	queryHash := listHash(struct {
		Limit     int
		Ascending bool
		States    map[string]bool
		Metadata  map[string]string
		Template  string
		After     time.Time
	}{query.limit, query.ascending, query.states, query.metadata, query.template, query.after})
	cursor := listCursor{Version: 1, Query: queryHash, Expires: h.clock().Add(listCursorTTL).Unix()}
	if query.nextToken != "" {
		var code string
		cursor, code = h.decodeListCursor(query.nextToken, queryHash)
		if code != "" {
			fail(400, code)
			return
		}
	}
	if !h.listBackendReady() {
		fail(503, "backend_readiness_indeterminate")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	// Adapter equality alone retains broken managed/schema/revision/key markers
	// inside the claimed adapter scope, so they cannot silently disappear.
	result, err := h.native.ListSandboxes(ctx, native.ListSandboxesRequest{Metadata: map[string]string{rules.MetaKeyAdapterID: h.adapterID}, Page: 1, PageSize: 200})
	if err != nil || result == nil {
		fail(503, "backend_unavailable_or_unsupported")
		return
	}
	p := result.Pagination
	pages := 0
	if p.TotalItems > 0 {
		pages = 1
	}
	if p.Page != 1 || p.PageSize != 200 || p.HasNextPage || p.TotalItems > 200 || p.TotalItems != len(result.Items) || p.TotalPages != pages {
		fail(503, "list_collection_incomplete")
		return
	}
	seen := map[string]bool{}
	// Validate the entire owning scope before applying ANY SDK filter.
	for _, s := range result.Items {
		if !isValidSandboxID(s.ID) || seen[s.ID] {
			fail(503, "list_collection_inconsistent")
			return
		}
		seen[s.ID] = true
		if s.Metadata[rules.MetaKeyAdapterID] != h.adapterID {
			fail(503, "list_scope_inconsistent")
			return
		}
		own := rules.DecodeSandboxOwnership(s.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
		if !own.Owned {
			fail(503, "instance_ownership_indeterminate")
			return
		}
		switch s.Status.State {
		case native.StateFailed:
			fail(503, "instance_failed")
			return
		case native.StateRunning, native.StateTerminated:
		case native.StatePaused:
			fail(503, "instance_paused_evidence_unsupported")
			return
		default:
			fail(503, "instance_state_indeterminate")
			return
		}
	}
	items := []sandboxInfoResponse{}
	for _, s := range result.Items {
		if s.Status.State == native.StateTerminated {
			continue
		}
		item, code := h.listProject(ctx, &s)
		if code != "" {
			fail(503, code)
			return
		}
		items = append(items, item)
	}
	filtered := []sandboxInfoResponse{}
	for _, s := range items {
		if !query.states[s.State] || (!query.after.IsZero() && s.StartedAt.Before(query.after)) || (query.template != "" && query.template != s.TemplateID) {
			continue
		}
		match := true
		for k, v := range query.metadata {
			if s.Metadata[k] != v {
				match = false
				break
			}
		}
		if match {
			filtered = append(filtered, s)
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		if a.StartedAt.Equal(b.StartedAt) {
			if query.ascending {
				return a.SandboxID < b.SandboxID
			}
			return a.SandboxID > b.SandboxID
		}
		if query.ascending {
			return a.StartedAt.Before(b.StartedAt)
		}
		return a.StartedAt.After(b.StartedAt)
	})
	// Hash the whole native owning set, not just the filtered SDK page.
	collection := append([]native.Sandbox(nil), result.Items...)
	sort.Slice(collection, func(i, j int) bool { return collection[i].ID < collection[j].ID })
	collectionHash := listHash(collection)
	if query.nextToken != "" && cursor.Collection != collectionHash {
		fail(503, "list_collection_changed")
		return
	}
	if cursor.Offset > len(filtered) {
		fail(400, "invalid_list_cursor")
		return
	}
	end := cursor.Offset + query.limit
	if end > len(filtered) {
		end = len(filtered)
	}
	startOffset := cursor.Offset
	var nextToken string
	if end < len(filtered) {
		cursor.Collection = collectionHash
		cursor.Offset = end
		nextToken = h.encodeListCursor(cursor)
	}
	filtered = filtered[startOffset:end]
	if ctx.Err() != nil || !h.listBackendReady() {
		fail(503, "backend_readiness_indeterminate")
		return
	}
	if cursor.Expires <= h.clock().Unix() {
		fail(400, "list_cursor_expired")
		return
	}
	if nextToken != "" {
		w.Header().Set("X-Next-Token", nextToken)
	}
	h.respondJSON(w, 200, reqID, false, filtered)
	h.logRequest(start, reqID, opList, "success", 200, "", "")
}

// Reuse E14 immutable signed facts, admission, authenticated readiness and
// reconciliation. No init/mutation/template lookup or inferred resource values.
func (h *Handler) listProject(ctx context.Context, s *native.Sandbox) (sandboxInfoResponse, string) {
	var out sandboxInfoResponse
	now := h.clock()
	if s.CreatedAt.IsZero() || s.CreatedAt.After(now) || s.ExpiresAt == nil || !s.ExpiresAt.After(now) || !s.ExpiresAt.After(s.CreatedAt) {
		return out, "instance_time_indeterminate"
	}
	own := rules.DecodeSandboxOwnership(s.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
	evidence, err := h.info.verify(s, own.Revision, now)
	if err != nil {
		return out, "instance_info_evidence_invalid"
	}
	open, err := h.admission.IsOpen(ctx, s.ID)
	if err != nil || !open {
		return out, "instance_admission_indeterminate"
	}
	token, err := h.tokenDeriver.Derive(s.ID)
	if err != nil {
		return out, "instance_readiness_indeterminate"
	}
	ep, err := h.native.GetEndpoint(ctx, s.ID, EnvdPort)
	if err != nil {
		return out, "backend_unavailable"
	}
	if !h.info.authenticated(ctx, ep, token) {
		return out, "instance_readiness_indeterminate"
	}
	after, err := h.native.GetSandbox(ctx, s.ID)
	if native.IsNotFound(err) {
		return out, "instance_changed_during_list"
	}
	if err != nil || after == nil {
		return out, "backend_unavailable"
	}
	finalOwn := rules.DecodeSandboxOwnership(after.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
	if after.Status.State == native.StateFailed {
		return out, "instance_failed"
	}
	if after.ID != s.ID || after.Status.State != native.StateRunning || !finalOwn.Owned || finalOwn.Revision != own.Revision || !after.CreatedAt.Equal(s.CreatedAt) || after.ExpiresAt == nil || !after.ExpiresAt.Equal(*s.ExpiresAt) {
		return out, "instance_changed_during_list"
	}
	final, err := h.info.verify(after, finalOwn.Revision, h.clock())
	if err != nil || final != evidence {
		return out, "instance_info_evidence_invalid"
	}
	// Include user metadata changes in reconciliation as well.
	if len(finalOwn.UserMetadata) != len(own.UserMetadata) {
		return out, "instance_changed_during_list"
	}
	for k, v := range own.UserMetadata {
		if finalOwn.UserMetadata[k] != v {
			return out, "instance_changed_during_list"
		}
	}
	open, err = h.admission.IsOpen(ctx, s.ID)
	if err != nil || !open {
		return out, "instance_admission_indeterminate"
	}
	if !after.ExpiresAt.After(h.clock()) {
		return out, "instance_time_indeterminate"
	}
	f := evidence.Facts
	return sandboxInfoResponse{TemplateID: own.Template.TemplateID, SandboxID: s.ID, ClientID: h.adapterID, StartedAt: s.CreatedAt, EndAt: *s.ExpiresAt, EnvdVersion: f.EnvdVersion, CPUCount: f.CPUCount, MemoryMB: f.MemoryMiB, DiskSizeMB: f.DiskBytes / (1 << 20), State: "running", Metadata: own.UserMetadata}, ""
}
