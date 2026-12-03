// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

type listFixture struct {
	f          *infoFixture
	envelope   map[string]any
	listStatus int
	lists      atomic.Int64
	readiness  string
}

func newListFixture(t *testing.T) *listFixture {
	t.Helper()
	f := newInfoFixture(t)
	lf := &listFixture{f: f, listStatus: 200}
	req, _ := http.NewRequest("GET", f.h.cfg.NativeAPIURL+"/sandboxes/"+f.sbx.ID, nil)
	req.Header.Set("OPEN-SANDBOX-API-KEY", f.h.cfg.NativeAPIKey.Reveal())
	// Obtain real fake-native HTTP wire data, not a second inventory model.
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var item map[string]any
	if res.StatusCode != 200 || json.Unmarshal(b, &item) != nil {
		t.Fatalf("native %d %s", res.StatusCode, b)
	}
	lf.envelope = map[string]any{"items": []any{item}, "pagination": map[string]any{"page": 1, "pageSize": 200, "totalItems": 1, "totalPages": 1, "hasNextPage": false}}
	target, _ := url.Parse(f.h.cfg.NativeAPIURL)
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: target.Scheme, Host: target.Host})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == target.Path+"/sandboxes" {
			lf.lists.Add(1)
			q := r.URL.Query()
			meta, _ := url.ParseQuery(q.Get("metadata"))
			if len(q) != 3 || q.Get("page") != "1" || q.Get("pageSize") != "200" || len(meta) != 1 || meta.Get(rules.MetaKeyAdapterID) != f.h.cfg.AdapterID {
				t.Error("native scope/filter drift")
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(lf.listStatus)
			json.NewEncoder(w).Encode(lf.envelope)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(backend.Close)
	cfg := *f.h.cfg
	cfg.NativeAPIURL = backend.URL + target.Path
	lf.readiness = filepath.Join(protectedListDir(t), "ready.json")
	cfg.ListReadinessPath = lf.readiness
	now := time.Now().UTC()
	receipt := map[string]any{"schema": "e16-native-list-readiness-v1", "native_api_url": cfg.NativeAPIURL, "native_commit": "48b0ead2a0d2648ba22c877383e95a00c0b3648a", "adapter_id": cfg.AdapterID, "observed_at": now, "valid_until": now.Add(4 * time.Minute), "crd_ready": true}
	data, _ := json.Marshal(receipt)
	if os.WriteFile(lf.readiness, data, 0600) != nil {
		t.Fatal("receipt")
	}
	f.client, err = native.NewClient(native.ClientConfig{BaseURL: cfg.NativeAPIURL, APIKey: cfg.NativeAPIKey, ReadMaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	f.mount(t, &cfg, f.verifier)
	return lf
}
func (lf *listFixture) call(t *testing.T, query string, key string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", lf.f.server.URL+"/compat/e2b/v2/sandboxes"+query, nil)
	req.Header.Set("X-API-KEY", key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)

	return res.StatusCode, b
}
func (lf *listFixture) item() map[string]any { return lf.envelope["items"].([]any)[0].(map[string]any) }
func TestBoundedListWireAndNoMutation(t *testing.T) {
	lf := newListFixture(t)
	before := lf.f.h.fakeNative.Stats()
	status, b := lf.call(t, "", testAdapterAPIKey)
	if status != 200 {
		t.Fatalf("%d %s", status, b)
	}
	var rows []map[string]any
	if json.Unmarshal(b, &rows) != nil || len(rows) != 1 {
		t.Fatal(string(b))
	}
	row := rows[0]
	if row["diskSizeMB"] != float64(9216) || row["memoryMB"] != float64(768) || row["state"] != "running" || row["templateID"] != "tpl-base" {
		t.Fatal(string(b))
	}
	for _, k := range []string{"envdAccessToken", "domain", "pauseMode", "alias"} {
		if _, ok := row[k]; ok {
			t.Fatal("unproved listed field " + k)
		}
	}
	after := lf.f.h.fakeNative.Stats()
	if before.Create != after.Create || before.Delete != after.Delete || before.PatchMetadata != after.PatchMetadata || lf.lists.Load() != 1 {
		t.Fatal("list mutated or repeated")
	}
}
func TestListWholeScopeBeforeFilters(t *testing.T) {
	for _, state := range []string{"Failed", "Unknown", "Pending", "Stopping", "Paused", "Pausing", "Resuming", "FutureState"} {
		t.Run(state, func(t *testing.T) {
			lf := newListFixture(t)
			bad := map[string]any{"id": "fsb-other", "status": map[string]any{"state": state}, "metadata": lf.item()["metadata"]}
			lf.envelope["items"] = append(lf.envelope["items"].([]any), bad)
			lf.envelope["pagination"].(map[string]any)["totalItems"] = 2
			status, b := lf.call(t, "?state=running&template=nonmatching&metadata=team%3Dhidden&startedAfter=2099-01-01T00%3A00%3A00Z&limit=1", testAdapterAPIKey)
			if status != 503 || !strings.Contains(string(b), "instance_") || lf.f.probes.Load() != 0 {
				t.Fatalf("%d %s", status, b)
			}
		})
	}
}
func TestListCompletenessOwnershipAndReadiness(t *testing.T) {
	tests := []struct {
		name, code string
		change     func(*listFixture)
	}{
		{"multi-page", "list_collection_incomplete", func(l *listFixture) {
			p := l.envelope["pagination"].(map[string]any)
			p["totalItems"] = 201
			p["totalPages"] = 2
			p["hasNextPage"] = true
		}},
		{"count-mismatch", "list_collection_incomplete", func(l *listFixture) { l.envelope["pagination"].(map[string]any)["totalItems"] = 0 }},
		{"missing-page-field", "backend_unavailable", func(l *listFixture) { delete(l.envelope["pagination"].(map[string]any), "hasNextPage") }},
		{"missing-items", "backend_unavailable", func(l *listFixture) { delete(l.envelope, "items") }},
		{"duplicate", "list_collection_inconsistent", func(l *listFixture) {
			l.envelope["items"] = append(l.envelope["items"].([]any), l.item())
			l.envelope["pagination"].(map[string]any)["totalItems"] = 2
		}},
		{"foreign", "list_scope_inconsistent", func(l *listFixture) { l.item()["metadata"].(map[string]any)[rules.MetaKeyAdapterID] = "other" }},
		{"missing-marker", "instance_ownership_indeterminate", func(l *listFixture) { delete(l.item()["metadata"].(map[string]any), rules.MetaKeyManaged) }},
		{"bad-revision", "instance_ownership_indeterminate", func(l *listFixture) { l.item()["metadata"].(map[string]any)[rules.MetaKeyRevision] = "unknown" }},
		{"bad-key-version", "instance_ownership_indeterminate", func(l *listFixture) { l.item()["metadata"].(map[string]any)[rules.MetaKeyHMACKeyVersion] = "old" }},
		{"backend", "backend_unavailable", func(l *listFixture) { l.listStatus = 503 }},
		{"unsupported-backend", "backend_unavailable", func(l *listFixture) { l.listStatus = 404 }},
		{"receipt-unprotected", "backend_readiness_indeterminate", func(l *listFixture) { os.Chmod(l.readiness, 0644) }},
		{"receipt-missing", "backend_readiness_indeterminate", func(l *listFixture) { os.Remove(l.readiness) }},
		{"receipt-expired", "backend_readiness_indeterminate", func(l *listFixture) {
			b, _ := os.ReadFile(l.readiness)
			var m map[string]any
			json.Unmarshal(b, &m)
			m["valid_until"] = time.Now().Add(-time.Minute)
			b, _ = json.Marshal(m)
			os.WriteFile(l.readiness, b, 0600)
		}},
		{"evidence", "instance_info_evidence_invalid", func(l *listFixture) { delete(l.item()["metadata"].(map[string]any), "e2b-shim-info-n") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lf := newListFixture(t)
			tt.change(lf)
			s, b := lf.call(t, "?state=paused", testAdapterAPIKey)
			if s != 503 || !strings.Contains(string(b), tt.code) {
				t.Fatalf("%d %s", s, b)
			}
		})
	}
}
func TestListFiltersQueriesEmptyAndAuth(t *testing.T) {
	lf := newListFixture(t)
	for _, q := range []string{"?state=paused", "?metadata=team%3Dmissing", "?template=not-present", "?startedAfter=2099-01-01T00%3A00%3A00Z"} {
		s, b := lf.call(t, q, testAdapterAPIKey)
		if s != 200 || strings.TrimSpace(string(b)) != "[]" {
			t.Fatalf("%s %d %s", q, s, b)
		}
	}
	for _, q := range []string{"?limit=0", "?limit=-1", "?limit=201", "?limit=1.0", "?limit=1&limit=2", "?state=failed", "?order=up", "?metadata=e2b-shim-managed%3Dtrue", "?metadata=team%3Da%252520b", "?metadata=team%3Da%26team%3Db", "?page=2", "?startedAfter=bad"} {
		s, b := lf.call(t, q, testAdapterAPIKey)
		if s != 400 {
			t.Fatalf("%s %d %s", q, s, b)
		}
	}
	s, b := lf.call(t, "?nextToken=opaque", testAdapterAPIKey)
	if s != 400 {
		t.Fatalf("%d %s", s, b)
	}
	before := lf.lists.Load()
	s, _ = lf.call(t, "", "bad")
	if s != 401 || lf.lists.Load() != before {
		t.Fatal("auth reached backend")
	}
	lf.envelope["items"] = []any{}
	p := lf.envelope["pagination"].(map[string]any)
	p["totalItems"] = 0
	p["totalPages"] = 0
	s, b = lf.call(t, "", testAdapterAPIKey)
	if s != 200 || strings.TrimSpace(string(b)) != "[]" {
		t.Fatalf("%d %s", s, b)
	}
}
func TestListLimitReturnsOneCompleteSDKPage(t *testing.T) {
	lf := newListFixture(t)
	f := lf.f
	// A second real native object with its own E14 receipt and admission.
	res, b := f.h.do(t, "POST", "/compat/e2b/v2/sandboxes", testAdapterAPIKey, `{"templateID":"base","metadata":{"team":"user"}}`)
	if res.StatusCode != 201 {
		t.Fatal(string(b))
	}
	var created struct {
		ID string `json:"sandboxID"`
	}
	json.Unmarshal(b, &created)
	s, err := f.client.GetSandbox(context.Background(), created.ID)
	if err != nil {
		t.Fatal(err)
	}
	e := f.evidence
	e.SandboxID = s.ID
	e.SandboxUID = "second-fixture-uid"
	e.CreatedAt = s.CreatedAt
	e.ReadyTransitionAt = *s.Status.LastTransitionAt
	e.ObservedAt = time.Now().UTC()
	patch, err := f.verifier.Seal(e)
	if err != nil {
		t.Fatal(err)
	}
	f.client.PatchMetadata(context.Background(), s.ID, patch)
	deriver, _ := rules.NewTokenDeriver(f.h.cfg.HMACKey, f.h.cfg.HMACKeyVersion, f.h.cfg.AdapterID)
	token, _ := deriver.Derive(s.ID)
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Access-Token") != token {
			w.WriteHeader(401)
		}
	}))
	t.Cleanup(guest.Close)
	f.h.fakeNative.SetEndpoint(s.ID, adapter.EnvdPort, native.Endpoint{URL: guest.URL})
	req, _ := http.NewRequest("GET", f.h.cfg.NativeAPIURL+"/sandboxes/"+s.ID, nil)
	req.Header.Set("OPEN-SANDBOX-API-KEY", f.h.cfg.NativeAPIKey.Reveal())
	raw, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Body.Close()
	var item map[string]any
	json.NewDecoder(raw.Body).Decode(&item)
	lf.envelope["items"] = append(lf.envelope["items"].([]any), item)
	lf.envelope["pagination"].(map[string]any)["totalItems"] = 2
	status, body := lf.call(t, "?limit=1", testAdapterAPIKey)
	if status != 200 {
		t.Fatalf("%d %s", status, body)
	}
	for _, order := range []string{"asc", "desc"} {
		status, body = lf.call(t, "?limit=2&order="+order, testAdapterAPIKey)
		if status != 200 {
			t.Fatalf("%d %s", status, body)
		}
		var rows []struct {
			ID string `json:"sandboxID"`
		}
		if json.Unmarshal(body, &rows) != nil || len(rows) != 2 {
			t.Fatal(string(body))
		}
		want := f.sbx.ID
		if order == "desc" {
			want = s.ID
		}
		if rows[0].ID != want {
			t.Fatalf("wrong %s order: %s", order, body)
		}
	}
}
func TestListPinnedSDK(t *testing.T) {
	python := os.Getenv("E16_PINNED_PYTHON")
	if python == "" {
		t.Skip("supply E16_PINNED_PYTHON for unmodified SDK HTTP verification")
	}
	for _, mode := range []string{"ok", "empty", "instance_failed", "instance_state_indeterminate", "instance_ownership_indeterminate", "backend_unavailable_or_unsupported", "list_collection_incomplete", "backend_readiness_indeterminate"} {
		t.Run(mode, func(t *testing.T) {
			lf := newListFixture(t)
			switch mode {
			case "empty":
				lf.envelope["items"] = []any{}
				p := lf.envelope["pagination"].(map[string]any)
				p["totalItems"] = 0
				p["totalPages"] = 0
			case "instance_failed":
				lf.item()["status"].(map[string]any)["state"] = "Failed"
			case "instance_state_indeterminate":
				lf.item()["status"].(map[string]any)["state"] = "Unknown"
			case "instance_ownership_indeterminate":
				lf.item()["metadata"].(map[string]any)[rules.MetaKeyRevision] = "missing"
			case "backend_unavailable_or_unsupported":
				lf.listStatus = 503
			case "list_collection_incomplete":
				p := lf.envelope["pagination"].(map[string]any)
				p["totalItems"] = 201
				p["totalPages"] = 2
				p["hasNextPage"] = true
			case "backend_readiness_indeterminate":
				os.Remove(lf.readiness)
			}
			cmd := exec.Command(python, "../../tests/list/check.py", lf.f.server.URL+"/compat/e2b", testAdapterAPIKey, lf.f.sbx.ID, mode)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("SDK: %v %s", err, output)
			}
			t.Log(string(output))
		})
	}
}
func TestListNativePageBoundaries(t *testing.T) {
	for _, count := range []int{0, 100, 199, 200} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			lf := newListFixture(t)
			metadata := lf.item()["metadata"]
			items := []any{}
			for i := 0; i < count; i++ {
				items = append(items, map[string]any{"id": fmt.Sprintf("fsb-terminal-%d", i), "status": map[string]any{"state": "Terminated"}, "metadata": metadata})
			}
			lf.envelope["items"] = items
			p := lf.envelope["pagination"].(map[string]any)
			p["totalItems"] = count
			p["totalPages"] = 0
			if count > 0 {
				p["totalPages"] = 1
			}
			status, b := lf.call(t, "?limit=1", testAdapterAPIKey)
			if status != 200 || strings.TrimSpace(string(b)) != "[]" || lf.lists.Load() != 1 {
				t.Fatalf("%d %s", status, b)
			}
		})
	}
}

func TestListReconcilesFailuresWithoutPartialOutput(t *testing.T) {
	lf := newListFixture(t)
	lf.f.onProbe = func() { lf.f.h.fakeNative.SetState(lf.f.sbx.ID, native.StateFailed, "fixture", "") }
	status, b := lf.call(t, "?metadata=team%3Dmissing", testAdapterAPIKey)
	if status != 503 || !strings.Contains(string(b), "instance_failed") {
		t.Fatalf("%d %s", status, b)
	}
}
func TestListAliasExplicitlyUnsupported(t *testing.T) {
	lf := newListFixture(t)
	status, b := lf.call(t, "?template=base", testAdapterAPIKey)
	if status != 501 || !strings.Contains(string(b), "list_template_alias_unsupported") {
		t.Fatalf("%d %s", status, b)
	}
}

func protectedListDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".e16-protected-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
