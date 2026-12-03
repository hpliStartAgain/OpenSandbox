// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

func TestInfoAnchorUsesAuthoritativeGetNeverPostClock(t *testing.T) {
	for _, post := range []any{"2026-12-03T06:19:44.757432Z", nil, "2099-01-01T00:00:00Z"} {
		f := newAutoInfoFixture(t)
		f.project = func(method string, data map[string]any) {
			if method == "POST" {
				data["createdAt"] = post
			} else {
				data["createdAt"] = "2026-12-03T06:19:44Z"
			}
		}
		st, id, b := f.create(t)
		if st != 201 {
			t.Fatalf("POST clock %v: %d %s", post, st, b)
		}
		st, b = f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
		var result struct {
			StartedAt string `json:"startedAt"`
		}
		_ = json.Unmarshal(b, &result)
		if st != 200 || result.StartedAt != "2026-12-03T06:19:44Z" {
			t.Fatalf("%d %s", st, b)
		}
		if f.patchRequests.Load() != 1 {
			t.Fatal("unexpected mutation count")
		}
	}
}

func TestInfoAnchorRejectsIdentityDriftBeforeInitAfterInitAndAfterPatch(t *testing.T) {
	fields := []string{"id", "created", "ready", "image", "adapter", "key", "revision", "schema"}
	for _, stage := range []int{1, 2, 3} {
		for _, field := range fields {
			t.Run(fmt.Sprintf("%s-%d", field, stage), func(t *testing.T) {
				f := newAutoInfoFixture(t)
				var gets atomic.Int64
				f.project = func(method string, data map[string]any) {
					if method != "GET" || gets.Add(1) != int64(stage) {
						return
					}
					switch field {
					case "id":
						data["id"] = "other-instance"
					case "created":
						at, _ := time.Parse(time.RFC3339Nano, data["createdAt"].(string))
						data["createdAt"] = at.Add(time.Second).Format(time.RFC3339Nano)
					case "ready":
						status := data["status"].(map[string]any)
						at, _ := time.Parse(time.RFC3339Nano, status["lastTransitionAt"].(string))
						status["lastTransitionAt"] = at.Add(time.Second).Format(time.RFC3339Nano)
					case "image":
						data["image"] = map[string]string{"uri": "other-template"}
					default:
						metadata := data["metadata"].(map[string]any)
						key := map[string]string{"adapter": rules.MetaKeyAdapterID, "key": rules.MetaKeyHMACKeyVersion, "revision": rules.MetaKeyRevision, "schema": rules.MetaKeySchema}[field]
						metadata[key] = "different"
					}
				}
				st, _, b := f.create(t)
				if st != 503 {
					t.Fatalf("%d %s", st, b)
				}
				wantPatches := int64(0)
				wantInit := 0
				if stage > 1 || field == "created" || field == "ready" {
					wantInit = 1
				}
				if stage == 3 {
					wantPatches = 1
				}
				if f.patchRequests.Load() != wantPatches || len(f.h.init.Calls()) != wantInit {
					t.Fatalf("stage %d: patches=%d init=%d", stage, f.patchRequests.Load(), len(f.h.init.Calls()))
				}
			})
		}
	}
}

func hideInfoCapsule(data map[string]any) {
	metadata := data["metadata"].(map[string]any)
	for key := range metadata {
		if strings.HasPrefix(key, "e2b-shim-info-") {
			delete(metadata, key)
		}
	}
}
func TestInfoPatchCacheLagWaitsForExactCapsuleWithoutMutationReplay(t *testing.T) {
	f := newAutoInfoFixture(t)
	var cached atomic.Int64
	f.project = func(method string, data map[string]any) {
		if method == "GET" && f.patchRequests.Load() > 0 && cached.Add(1) <= 3 {
			hideInfoCapsule(data)
		}
	}
	st, id, b := f.create(t)
	if st != 201 {
		t.Fatalf("%d %s", st, b)
	}
	if cached.Load() < 4 || f.patchRequests.Load() != 1 {
		t.Fatalf("GETs=%d PATCHs=%d", cached.Load(), f.patchRequests.Load())
	}
	st, b = f.request(t, "GET", "/compat/e2b/sandboxes/"+id, "")
	if st != 200 {
		t.Fatalf("%d %s", st, b)
	}
}
func TestInfoPatchCacheLagCannotAdoptChangedAnchor(t *testing.T) {
	f := newAutoInfoFixture(t)
	var reads atomic.Int64
	f.project = func(method string, data map[string]any) {
		if method == "GET" && f.patchRequests.Load() > 0 {
			if reads.Add(1) == 1 {
				hideInfoCapsule(data)
			} else {
				data["createdAt"] = "2026-01-01T00:00:00Z"
			}
		}
	}
	st, _, b := f.create(t)
	if st != 503 || f.patchRequests.Load() != 1 {
		t.Fatalf("%d %s", st, b)
	}
}
func TestInfoPatchMissingCapsuleHasBoundedReadOnlyWait(t *testing.T) {
	f := newAutoInfoFixture(t)
	var reads atomic.Int64
	f.project = func(method string, data map[string]any) {
		if method == "GET" && f.patchRequests.Load() > 0 {
			reads.Add(1)
			hideInfoCapsule(data)
		}
	}
	ah, err := adapter.New(adapter.Options{Config: f.h.cfg, Native: f.client(t), Initializer: f.h.init, Admission: f.h.admission, ReadinessTimeout: 150 * time.Millisecond, ReadinessPollInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(ah)
	t.Cleanup(f.server.Close)
	start := time.Now()
	st, _, b := f.create(t)
	if st != 503 || f.patchRequests.Load() != 1 || reads.Load() < 2 || time.Since(start) > 2*time.Second {
		t.Fatalf("status=%d reads=%d patches=%d %s", st, reads.Load(), f.patchRequests.Load(), b)
	}
}
func TestInfoApprovedTemplateMustStillMatchAfterPatch(t *testing.T) {
	f := newAutoInfoFixture(t)
	f.project = func(method string, _ map[string]any) {
		if method == "PATCH" {
			f.mu.Lock()
			f.template.Status.ManifestRef = "unapproved-post-patch-template"
			f.mu.Unlock()
		}
	}
	st, _, b := f.create(t)
	if st != 503 || f.patchRequests.Load() != 1 {
		t.Fatalf("%d %s", st, b)
	}
}

func TestInfoCreateChecksTemplateTimeAndReservedMetadata(t *testing.T) {
	for _, tc := range []struct {
		name    string
		patches int64
	}{
		{"sandbox-before-template", 0},
		{"unused-capsule-chunk", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAutoInfoFixture(t)
			f.project = func(method string, data map[string]any) {
				if method != "GET" {
					return
				}
				if tc.name == "sandbox-before-template" {
					data["createdAt"] = "2025-12-31T00:00:00Z"
				} else if f.patchRequests.Load() != 0 {
					data["metadata"].(map[string]any)["e2b-shim-info-47"] = "vstalev"
				}
			}
			status, _, _ := f.create(t)
			if status != 503 || f.patchRequests.Load() != tc.patches {
				t.Fatalf("status=%d, metadata writes=%d", status, f.patchRequests.Load())
			}
		})
	}
}
