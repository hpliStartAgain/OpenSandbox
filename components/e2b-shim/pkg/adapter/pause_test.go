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
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

// HTTP fixture for the agreed native prototype, consumed by the real Client.
// It proves REST/adapter behavior, not the prototype server's K8s/CAS internals.
type pauseWire struct {
	mu                   sync.Mutex
	o                    native.PauseObservation
	reads, posts, drains int
	old                  bool
	conflict             int
	lost                 bool
	pending              bool
	receipt              func(*native.PauseReceipt)
	after                func(*native.PauseObservation)
}

func newPauseWire() *pauseWire {
	e := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	return &pauseWire{o: native.PauseObservation{Protocol: native.LifecycleProtocol, SandboxID: "sbx-1", Namespace: "scope", UID: "uid-one", Generation: 7, ExpiresAt: &e, State: native.StateRunning, DesiredState: "Running", Ownership: map[string]string{
		rules.MetaKeyManaged: "true", rules.MetaKeySchema: rules.MetaSchemaV1, rules.MetaKeyAdapterID: testAdapterID, rules.MetaKeyRevision: "tpl-base.rev-1", rules.MetaKeyHMACKeyVersion: testKeyVersion,
	}}}
}
func (m *pauseWire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Header.Get("OPEN-SANDBOX-API-KEY") != testNativeAPIKey {
		w.WriteHeader(401)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/sandboxes/sbx-1":
		json.NewEncoder(w).Encode(map[string]any{"id": m.o.SandboxID, "createdAt": "2026-01-01T00:00:00Z", "expiresAt": m.o.ExpiresAt, "metadata": m.o.Ownership, "status": map[string]any{"state": m.o.State}})
	case "GET /v1/internal/e2b/sandboxes/sbx-1/pause-state":
		m.reads++
		if m.old {
			w.WriteHeader(404)
			return
		}
		o := m.o
		o.Ownership = maps.Clone(o.Ownership)
		if m.posts > 0 && m.after != nil {
			m.after(&o)
		}
		if m.posts > 0 && m.pending {
			o.State = native.StatePending
			o.Released = false
			o.CheckpointIdentity = nil
		}
		json.NewEncoder(w).Encode(o)
	case "POST /v1/internal/e2b/sandboxes/sbx-1/pause":
		m.posts++
		if m.drains != 1 {
			w.WriteHeader(500)
			return
		}
		var f native.PauseFence
		if json.NewDecoder(r.Body).Decode(&f) != nil || f.UID != m.o.UID || f.Namespace != m.o.Namespace || f.Generation != m.o.Generation {
			w.WriteHeader(412)
			return
		}
		if m.conflict != 0 {
			w.WriteHeader(m.conflict)
			return
		}
		pre := m.o.Generation
		m.o.Generation++
		m.o.State = native.StatePaused
		m.o.DesiredState = "Paused"
		m.o.Released = true
		identity := "opaque-full-state-v1"
		m.o.CheckpointIdentity = &identity
		receipt := native.PauseReceipt{Protocol: native.LifecycleProtocol, SandboxID: "sbx-1", Namespace: m.o.Namespace, UID: m.o.UID, PreGeneration: pre, Generation: m.o.Generation}
		if m.lost {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		if m.receipt != nil {
			m.receipt(&receipt)
		}
		json.NewEncoder(w).Encode(receipt)
	default:
		w.WriteHeader(500)
	}
}

type wireDrain struct {
	*adapter.MemoryAdmissionController
	m    *pauseWire
	hook func() error
}

func (a *wireDrain) CloseAndDrain(ctx context.Context, id string) error {
	if err := a.Close(ctx, id); err != nil {
		return err
	}
	a.m.mu.Lock()
	a.m.drains++
	a.m.mu.Unlock()
	if a.hook != nil {
		return a.hook()
	}
	return nil
}
func pauseFixture(t *testing.T, m *pauseWire) (*adapter.Handler, *wireDrain) {
	t.Helper()
	cfg := newHarness(t, harnessOpts{}).cfg
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	c, err := native.NewClient(native.ClientConfig{BaseURL: srv.URL + "/v1", APIKey: cfg.NativeAPIKey, ReadMaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	a := &wireDrain{MemoryAdmissionController: adapter.NewMemoryAdmissionController(), m: m}
	if err := a.Open(context.Background(), adapter.AdmissionRecord{SandboxID: "sbx-1", TemplateRevision: "tpl-base.rev-1", EnvdVersion: "0.1.4", Initialized: true}); err != nil {
		t.Fatal(err)
	}
	h, err := adapter.New(adapter.Options{Config: cfg, Native: c, Initializer: &fakeInitializer{}, Admission: a, NativePrototype: true, ReadinessTimeout: 45 * time.Millisecond, ReadinessPollInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return h, a
}
func callPause(h *adapter.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/compat/e2b/sandboxes/sbx-1/pause", strings.NewReader(body))
	r.Header.Set("X-API-KEY", testAdapterAPIKey)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func checkPause(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status=%d want=%d body=%s", w.Code, status, w.Body.String())
	}
	if status == 503 && w.Header().Get("Should-Retry") != "false" {
		t.Fatal("missing no-retry")
	}
}
func TestPauseIntegratedREST(t *testing.T) {
	m := newPauseWire()
	h, a := pauseFixture(t, m)
	checkPause(t, callPause(h, `{}`), 204)
	// A second explicit SDK call reconciles an existing checkpoint and returns
	// False, without borrowing the native idempotent no-op as a fresh success.
	checkPause(t, callPause(h, `{"memory":true}`), 409)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.posts != 1 || m.drains != 2 {
		t.Fatalf("posts=%d drains=%d", m.posts, m.drains)
	}
	if open, _ := a.IsOpen(context.Background(), "sbx-1"); open {
		t.Fatal("pause reopened admission")
	}
}
func TestPauseIntegratedFailureProjection(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before        func(*pauseWire)
		after         func(*native.PauseObservation)
		status, posts int
	}{
		{name: "old server", before: func(m *pauseWire) { m.old = true }, status: 503},
		{name: "pending", before: func(m *pauseWire) { m.o.State = native.StatePending }, status: 503},
		{name: "pausing", before: func(m *pauseWire) { m.o.State = native.StatePausing }, status: 503},
		{name: "resuming", before: func(m *pauseWire) { m.o.State = native.StateResuming }, status: 503},
		{name: "failed", before: func(m *pauseWire) { m.o.State = native.StateFailed }, status: 503},
		{name: "stopping", before: func(m *pauseWire) { m.o.State = native.StateStopping }, status: 503},
		{name: "terminated", before: func(m *pauseWire) { m.o.State = native.StateTerminated }, status: 404},
		{name: "unowned", before: func(m *pauseWire) { m.o.Ownership[rules.MetaKeyAdapterID] = "other" }, status: 404},
		{name: "expired", before: func(m *pauseWire) { e := time.Unix(1, 0); m.o.ExpiresAt = &e }, status: 404},
		{name: "infinite", before: func(m *pauseWire) { m.o.ExpiresAt = nil }, status: 503},
		{name: "delete in progress", before: func(m *pauseWire) { m.o.Deleting = true }, status: 503},
		{name: "native conflict", before: func(m *pauseWire) { m.conflict = 409 }, status: 503, posts: 1},
		{name: "precondition lost", before: func(m *pauseWire) { m.conflict = 412 }, status: 503, posts: 1},
		{name: "ambiguous", before: func(m *pauseWire) { m.conflict = 503 }, status: 503, posts: 1},
		{name: "response lost", before: func(m *pauseWire) { m.lost = true }, status: 503, posts: 1},
		{name: "bad receipt", before: func(m *pauseWire) { m.receipt = func(r *native.PauseReceipt) { r.PreGeneration-- } }, status: 503, posts: 1},
		{name: "poll budget", before: func(m *pauseWire) { m.pending = true }, status: 503, posts: 1},
		{name: "other uid", after: func(o *native.PauseObservation) { o.UID = "replacement" }, status: 503, posts: 1},
		{name: "other namespace", after: func(o *native.PauseObservation) { o.Namespace = "other" }, status: 503, posts: 1},
		{name: "resume repause", after: func(o *native.PauseObservation) { o.Generation += 2 }, status: 503, posts: 1},
		{name: "reset generation", after: func(o *native.PauseObservation) { o.Generation++ }, status: 503, posts: 1},
		{name: "no checkpoint", after: func(o *native.PauseObservation) { o.CheckpointIdentity = nil }, status: 503, posts: 1},
		{name: "release incomplete", after: func(o *native.PauseObservation) { o.Released = false }, status: 503, posts: 1},
		{name: "resume intent", after: func(o *native.PauseObservation) { o.DesiredState = "Running" }, status: 503, posts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newPauseWire()
			if tc.before != nil {
				tc.before(m)
			}
			m.after = tc.after
			h, a := pauseFixture(t, m)
			checkPause(t, callPause(h, `{}`), tc.status)
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.posts != tc.posts {
				t.Fatalf("posts=%d want=%d", m.posts, tc.posts)
			}
			if m.drains > 0 {
				if open, _ := a.IsOpen(context.Background(), "sbx-1"); open {
					t.Fatal("error reopened admission")
				}
			}
		})
	}
}
func TestPauseDrainAndCheckpointRaces(t *testing.T) {
	for _, tc := range []string{"changed checkpoint", "changed generation", "resume", "drain failure"} {
		t.Run(tc, func(t *testing.T) {
			m := newPauseWire()
			m.o.State = native.StatePaused
			m.o.DesiredState = "Paused"
			m.o.Released = true
			cp := "opaque-original"
			m.o.CheckpointIdentity = &cp
			h, a := pauseFixture(t, m)
			a.hook = func() error {
				m.mu.Lock()
				defer m.mu.Unlock()
				switch tc {
				case "changed checkpoint":
					s := "opaque-other"
					m.o.CheckpointIdentity = &s
				case "changed generation":
					m.o.Generation++
				case "resume":
					m.o.State = native.StateRunning
				case "drain failure":
					return fmt.Errorf("still active")
				}
				return nil
			}
			checkPause(t, callPause(h, `{}`), 503)
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.posts != 0 {
				t.Fatal("already paused path mutated native")
			}
		})
	}
}
func TestPauseInvalidBodyHasNoSideEffects(t *testing.T) {
	m := newPauseWire()
	h, _ := pauseFixture(t, m)
	for _, s := range []string{``, `null`, `{"memory":false}`, `{"memory":true,"memory":true}`, `{"other":1}`} {
		checkPause(t, callPause(h, s), 400)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.posts != 0 || m.reads != 0 || m.drains != 0 {
		t.Fatal("invalid request caused effects")
	}
	r := httptest.NewRequest("POST", "/compat/e2b/sandboxes/sbx-1/pause", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("missing E2B auth accepted")
	}
}
