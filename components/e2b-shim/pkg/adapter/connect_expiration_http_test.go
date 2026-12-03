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

package adapter_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

// This test uses only v1 public Go types so it also runs against the frozen
// read-only E12c source. That input must fail with 503 instead of this 200.
func TestConnectExpirationWireHTTPRegression(t *testing.T) {
	f := newConnectFixture(t, true, nil)
	expiry := time.Now().Add(20 * time.Second)
	f.n.sandbox.ExpiresAt = &expiry
	f.n.observation.ExpiresAt = &expiry
	_ = f.a.MemoryAdmissionController.Open(context.Background(), trustedConnectRecord(f))
	var posts atomic.Int32
	var mu sync.Mutex
	var state = &expiry
	var generation int64 = 7
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("OPEN-SANDBOX-API-KEY") != testNativeAPIKey {
			t.Error("native auth missing")
		}
		switch r.URL.Path {
		case "/v1/sandboxes/sbx-1":
			s := *f.n.sandbox
			s.ExpiresAt = state
			_ = json.NewEncoder(w).Encode(map[string]any{"id": s.ID, "createdAt": s.CreatedAt, "expiresAt": s.ExpiresAt, "metadata": s.Metadata, "status": map[string]string{"state": "Running"}})
		case "/v1/internal/e2b/sandboxes/sbx-1/pause-state":
			o := *f.n.observation
			o.ExpiresAt = state
			o.Generation = generation
			_ = json.NewEncoder(w).Encode(o)
		case "/v1/sandboxes/sbx-1/endpoints/49983":
			_ = json.NewEncoder(w).Encode(map[string]any{"endpoint": "http://127.0.0.1:49983", "headers": map[string]string{}})
		case "/v1/internal/e2b/sandboxes/sbx-1/expiration":
			posts.Add(1)
			var req map[string]json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&req)
			var target time.Time
			_ = json.Unmarshal(req["expiresAt"], &target)
			previous := *state
			state = &target
			generation++
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": "e2b-lifecycle-v2", "sandboxId": "sbx-1", "namespace": "ns", "uid": "uid", "preGeneration": 7, "generation": generation,
				"state": "Running", "previousExpiresAt": previous, "expiresAt": target, "checkpointIdentity": nil})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	cfg := newHarness(t, harnessOpts{}).cfg
	c, err := native.NewClient(native.ClientConfig{BaseURL: srv.URL + "/v1", APIKey: cfg.NativeAPIKey})
	if err != nil {
		t.Fatal(err)
	}
	f.h, err = adapter.New(adapter.Options{Config: cfg, Native: c, Initializer: f.p, Admission: f.a, NativePrototype: true, ReadinessTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	checkConnect(t, f, connectCall(f, `{}`), 200)
	mu.Lock()
	defer mu.Unlock()
	if posts.Load() != 1 || generation != 8 {
		t.Fatal("expected exactly one conditional expiration")
	}
}
