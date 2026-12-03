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

package native_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func TestReadinessAuthenticatedSingleObject(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		ready  bool
	}{
		{"fast-sandbox absent", 404, `{"code":"FSB::SANDBOX_NOT_FOUND"}`, true},
		{"k8s absent", 404, `{"code":"KUBERNETES::SANDBOX_NOT_FOUND"}`, false},
		{"docker absent", 404, `{"code":"DOCKER::SANDBOX_NOT_FOUND"}`, false},
		{"present", 200, fmt.Sprintf(`{"id":%q,"status":{"state":"Running"}}`, native.ReadinessProbeID), true},
		{"wrong identity", 200, `{"id":"other","status":{"state":"Running"}}`, false},
		{"missing auth", 401, `{"code":"MISSING_API_KEY"}`, false},
		{"denied", 403, `{"code":"FORBIDDEN"}`, false},
		{"path absent", 404, `{"detail":"Not Found"}`, false},
		{"generic absent", 404, `{"code":"NOT_FOUND"}`, false},
		{"malformed", 200, `not json`, false},
		{"oversized", 404, `{"code":"FSB::SANDBOX_NOT_FOUND","message":"` + strings.Repeat("x", 1<<20) + `"}`, false},
		{"redirect", 302, ``, false},
		{"unavailable", 503, `sensitive native diagnostic`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.URL.Path != "/v1/sandboxes/fsb-00000000-0000-4000-8000-000000000027" || r.URL.RawQuery != "" || r.Header.Get("OPEN-SANDBOX-API-KEY") != fakeNativeAPIKey {
					t.Error("probe left the authenticated single-get contract")
				}
				w.Header().Set("Location", "/must-not-follow")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client := mustNewClient(t, server.URL+"/v1", nil)
			err := client.CheckReadiness(context.Background())
			if (err == nil) != tc.ready || calls.Load() != 1 {
				t.Fatalf("ready=%v want=%v calls=%d", err == nil, tc.ready, calls.Load())
			}
			if err != nil {
				want := "schema"
				switch tc.name {
				case "missing auth", "denied":
					want = "auth"
				case "redirect":
					want = "redirect"
				case "unavailable":
					want = "backend_unavailable"
				}
				if native.ReadinessClass(err) != want {
					t.Errorf("class=%s want=%s", native.ReadinessClass(err), want)
				}
			}
		})
	}
}

func TestReadinessContextBoundsNativeRead(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	c := mustNewClient(t, s.URL, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if native.ReadinessClass(c.CheckReadiness(ctx)) != "transport" || time.Since(start) > time.Second {
		t.Fatal("probe failed to honor context deadline")
	}
	var zero *native.Client
	if native.ReadinessClass(zero.CheckReadiness(context.Background())) != "config" {
		t.Fatal("uninitialized client is ready")
	}
}
