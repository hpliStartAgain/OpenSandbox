// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/internal/fakenative"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

type autoInfoFixture struct {
	h             *harness
	server        *httptest.Server
	mu            sync.Mutex
	template      native.InfoTemplate
	image         string
	corrupt       bool
	patchRequests atomic.Int64
	tokens        map[string]bool
	project       func(string, map[string]any)
}

func autoInfoFacts() adapter.InfoFacts {
	f := infoFacts()
	f.TemplateCreatedAt = "2026-01-01T00:00:00Z"
	f.ManifestRef = "s3://fixture/publish/" + f.ArtifactDigest[:16] + "/manifest.json"
	f.TemplateFormat = "native"
	f.SourceImageURI = "registry.invalid/envd@sha256:" + strings.Repeat("c", 64)
	return f
}
func newAutoInfoFixture(t *testing.T) *autoInfoFixture {
	t.Helper()
	f := &autoInfoFixture{image: "native-tpl-base", tokens: make(map[string]bool)}
	facts := autoInfoFacts()
	f.template.TemplateID = facts.NativeTemplateID
	f.template.Image = facts.SourceImageURI
	f.template.Format = facts.TemplateFormat
	f.template.CreatedAt, _ = time.Parse(time.RFC3339Nano, facts.TemplateCreatedAt)
	f.template.Status.Phase = "Succeeded"
	f.template.Status.ManifestRef = facts.ManifestRef
	f.h = newHarness(t, harnessOpts{nativeHandler: func(fn *fakenative.Server) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/templates/native-tpl-base" {
				if r.Method != "GET" || r.Header.Get("OPEN-SANDBOX-API-KEY") != testNativeAPIKey {
					t.Error("wrong template authentication or method")
					w.WriteHeader(401)
					return
				}
				f.mu.Lock()
				snapshot := f.template
				f.mu.Unlock()
				_ = json.NewEncoder(w).Encode(snapshot)
				return
			}
			if r.Method == "PATCH" && strings.HasSuffix(r.URL.Path, "/metadata") {
				f.patchRequests.Add(1)
			}
			recorder := httptest.NewRecorder()
			fn.Handler().ServeHTTP(recorder, r)
			var data map[string]any
			body := recorder.Body.Bytes()
			if json.Unmarshal(body, &data) == nil && data["id"] != nil {
				f.mu.Lock()
				image := f.image
				f.mu.Unlock()
				data["image"] = map[string]string{"uri": image}
				// Native POST uses its request clock. GET/PATCH use the CR's
				// second-precision creationTimestamp; neither is rounded to
				// match the other by the product implementation.
				if text, ok := data["createdAt"].(string); ok {
					at, err := time.Parse(time.RFC3339Nano, text)
					if err != nil {
						t.Fatal(err)
					}
					if r.Method == "POST" {
						data["createdAt"] = at.Add(757432 * time.Microsecond).Format(time.RFC3339Nano)
					} else {
						data["createdAt"] = at.Truncate(time.Second).Format(time.RFC3339Nano)
					}
				}

				if r.Method == "GET" {
					f.mu.Lock()
					corrupt := f.corrupt
					f.mu.Unlock()
					if metadata, ok := data["metadata"].(map[string]any); ok && corrupt && metadata["e2b-shim-info-n"] != nil {
						metadata["e2b-shim-info-0"] = "vbrokenv"
					}
				}
				f.mu.Lock()
				project := f.project
				f.mu.Unlock()
				if project != nil {
					project(r.Method, data)
				}
				body, _ = json.Marshal(data)
			}
			for k, v := range recorder.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(recorder.Code)
			_, _ = w.Write(body)
		})
	}})
	cfg := f.h.cfg
	profile := adapter.InfoProfile{Schema: "e14-instance-info-v1", Revisions: []adapter.InfoFacts{facts}}
	path := filepath.Join(t.TempDir(), "profile.json")
	b, _ := json.Marshal(profile)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.InfoProfilePath = path
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/metrics" {
			t.Error("unexpected guest request")
			w.WriteHeader(500)
			return
		}
		f.mu.Lock()
		valid := f.tokens[r.Header.Get("X-Access-Token")]
		f.mu.Unlock()
		if !valid {
			w.WriteHeader(401)
		} else {
			w.WriteHeader(200)
		}
	}))
	t.Cleanup(guest.Close)
	f.h.init.fn = func(_ context.Context, r adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
		f.mu.Lock()
		f.tokens[r.AccessToken] = true
		f.mu.Unlock()
		return &adapter.EnvdInitResult{EnvdVersion: r.ExpectedEnvdVersion}, nil
	}
	f.h.fakeNative.SetEndpoint("*", adapter.EnvdPort, native.Endpoint{URL: guest.URL})
	ah, err := adapter.New(adapter.Options{Config: cfg, Native: f.client(t), Initializer: f.h.init, Admission: f.h.admission, ReadinessTimeout: time.Second, ReadinessPollInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(ah)
	t.Cleanup(f.server.Close)
	return f
}
func (f *autoInfoFixture) client(t *testing.T) *native.Client {
	t.Helper()
	c, err := native.NewClient(native.ClientConfig{BaseURL: f.h.cfg.NativeAPIURL, APIKey: f.h.cfg.NativeAPIKey, ReadMaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func (f *autoInfoFixture) request(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, f.server.URL+path, bytes.NewBufferString(body))
	req.Header.Set("X-API-KEY", testAdapterAPIKey)
	res, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}
func (f *autoInfoFixture) create(t *testing.T) (int, string, []byte) {
	t.Helper()
	st, b := f.request(t, "POST", "/compat/e2b/v2/sandboxes", `{"templateID":"base","metadata":{"team":"user"}}`)
	var result struct {
		ID string `json:"sandboxID"`
	}
	_ = json.Unmarshal(b, &result)
	return st, result.ID, b
}

func TestInfoOrdinaryTwoCreatesAutomaticallyProduceConsumableEvidence(t *testing.T) {
	f := newAutoInfoFixture(t)
	ids := map[string]bool{}
	for range 2 {
		st, id, b := f.create(t)
		if st != 201 || id == "" || ids[id] {
			t.Fatalf("%d %s", st, b)
		}
		ids[id] = true
		st, b = f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
		var info map[string]any
		_ = json.Unmarshal(b, &info)
		if st != 200 || info["sandboxID"] != id || info["memoryMB"] != float64(768) || info["diskSizeMB"] != float64(9216) {
			t.Fatalf("%d %s", st, b)
		}
		if len(info["metadata"].(map[string]any)) != 1 {
			t.Fatal("private evidence leaked")
		}
	}
	if path := os.Getenv("E14_AUTO_WIRE_CAPTURE"); path != "" {
		for id := range ids {
			_, wire := f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
			if err := os.WriteFile(path, wire, 0600); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	stats := f.h.fakeNative.Stats()
	if stats.Create != 2 || stats.PatchMetadata != 2 || len(f.h.init.Calls()) != 2 {
		t.Fatalf("unexpected writes %+v", stats)
	}
	// Existing evidence continues to describe the original approved revision.
	f.mu.Lock()
	f.template.Status.ManifestRef = "new-unapproved-artifact"
	f.template.CreatedAt = f.template.CreatedAt.Add(time.Hour)
	f.mu.Unlock()
	for id := range ids {
		st, b := f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
		if st != 200 {
			t.Fatalf("directory changed historical facts: %d %s", st, b)
		}
	}
}
func TestInfoCreateRejectsChangedTemplateBeforeAllocation(t *testing.T) {
	for _, field := range []string{"manifest", "created", "source", "phase"} {
		t.Run(field, func(t *testing.T) {
			f := newAutoInfoFixture(t)
			f.mu.Lock()
			switch field {
			case "manifest":
				f.template.Status.ManifestRef = "different"
			case "created":
				f.template.CreatedAt = f.template.CreatedAt.Add(time.Second)
			case "source":
				f.template.Image = "registry.invalid/mutable:tag"
			case "phase":
				f.template.Status.Phase = "Building"
			}
			f.mu.Unlock()
			st, _, b := f.create(t)
			if st != 503 || !strings.Contains(string(b), "info_template_unverified") {
				t.Fatalf("%d %s", st, b)
			}
			if f.h.fakeNative.Stats().Create != 0 || len(f.h.init.Calls()) != 0 {
				t.Fatal("allocated unverified template")
			}
		})
	}
}
func TestInfoCreateRechecksActualObjectAndTemplateAfterInit(t *testing.T) {
	for _, name := range []string{"actual-image", "post-init-manifest"} {
		t.Run(name, func(t *testing.T) {
			f := newAutoInfoFixture(t)
			f.h.init.fn = func(_ context.Context, req adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
				f.mu.Lock()
				if name == "actual-image" {
					f.image = "different-template"
				} else {
					f.template.Status.ManifestRef = "changed-after-allocation"
				}
				f.mu.Unlock()
				return &adapter.EnvdInitResult{EnvdVersion: req.ExpectedEnvdVersion}, nil
			}
			st, _, b := f.create(t)
			if st != 503 || !strings.Contains(string(b), "info_evidence_persist_failed") {
				t.Fatalf("%d %s", st, b)
			}
			stats := f.h.fakeNative.Stats()
			if stats.PatchMetadata != 0 || stats.Delete != 1 {
				t.Fatalf("wrong cleanup %+v", stats)
			}
		})
	}
}
func TestInfoCreateLostEvidenceReplyReconcilesWithoutReplay(t *testing.T) {
	for _, execute := range []bool{true, false} {
		f := newAutoInfoFixture(t)
		f.h.fakeNative.AddFault(fakenative.FaultRule{Operation: "patch_metadata", Remaining: 1, DropAfterExecute: execute, DropBeforeExecute: !execute})
		st, id, b := f.create(t)
		if execute {
			if st != 201 {
				t.Fatalf("persisted lost reply %d %s", st, b)
			}
			st, b = f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
			if st != 200 {
				t.Fatalf("%d %s", st, b)
			}
		} else if st != 503 {
			t.Fatalf("missing write %d %s", st, b)
		}
		if f.patchRequests.Load() != 1 {
			t.Fatal("replayed evidence write")
		}
	}
}
func TestInfoPendingDuringSecondReadIsConflict(t *testing.T) {
	f := newInfoFixture(t)
	f.onProbe = func() { _ = f.h.fakeNative.SetState(f.sbx.ID, native.StatePending, "provisioning", "") }
	st, b := f.get(t, testAdapterAPIKey)
	if st != 409 {
		t.Fatalf("%d %s", st, b)
	}
}

func TestInfoCreateBadEvidenceReadbackFailsAndCleansUp(t *testing.T) {
	f := newAutoInfoFixture(t)
	f.mu.Lock()
	f.corrupt = true
	f.mu.Unlock()
	st, _, b := f.create(t)
	if st != 503 || !strings.Contains(string(b), "info_evidence_persist_failed") {
		t.Fatalf("%d %s", st, b)
	}
	if f.patchRequests.Load() != 1 || f.h.fakeNative.Stats().Delete != 1 {
		t.Fatal("wrong write/cleanup counts")
	}
}

func TestInfoAutomaticEvidenceRejectsDifferentActualImageOnLaterGet(t *testing.T) {
	f := newAutoInfoFixture(t)
	st, id, b := f.create(t)
	if st != 201 {
		t.Fatalf("%d %s", st, b)
	}
	f.mu.Lock()
	f.image = "unapproved-replacement"
	f.mu.Unlock()
	st, b = f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
	if st != 503 {
		t.Fatalf("%d %s", st, b)
	}
}
func TestInfoDisabledCreateDoesNotWriteEvidence(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	st, b := h.do(t, "POST", "/compat/e2b/v2/sandboxes", testAdapterAPIKey, `{"templateID":"base"}`)
	if st.StatusCode != 201 || h.fakeNative.Stats().PatchMetadata != 0 {
		t.Fatalf("unexpected default side effect %d %s", st.StatusCode, b)
	}
}

func TestInfoLegacyManualProfileDoesNotAddCreateWrites(t *testing.T) {
	f := newAutoInfoFixture(t)
	b, _ := json.Marshal(infoProfile())
	if err := os.WriteFile(f.h.cfg.InfoProfilePath, b, 0600); err != nil {
		t.Fatal(err)
	}
	ah, err := adapter.New(adapter.Options{Config: f.h.cfg, Native: f.client(t), Initializer: f.h.init, Admission: f.h.admission})
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(ah)
	t.Cleanup(f.server.Close)
	st, id, wire := f.create(t)
	if st != 201 || f.patchRequests.Load() != 0 {
		t.Fatalf("%d %s", st, wire)
	}
	st, wire = f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
	if st != 501 {
		t.Fatalf("%d %s", st, wire)
	}
}
