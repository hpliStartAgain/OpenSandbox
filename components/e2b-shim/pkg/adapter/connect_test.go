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
	"errors"
	"maps"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

type connectNative struct {
	native.Lifecycle
	sandbox                        *native.Sandbox
	observation                    *native.PauseObservation
	observes, endpoints, mutations atomic.Int32
	get                            func() (*native.Sandbox, error)
	observe                        func(int) (*native.PauseObservation, error)
	endpoint                       func(int) (*native.Endpoint, error)
}

func (n *connectNative) GetSandbox(_ context.Context, id string) (*native.Sandbox, error) {
	if id != n.sandbox.ID {
		return nil, &native.CallError{Outcome: native.OutcomeDefiniteFailure, HTTPStatus: 404}
	}
	if n.get != nil {
		return n.get()
	}
	return n.sandbox, nil
}
func (n *connectNative) ObservePause(_ context.Context, _ string) (*native.PauseObservation, error) {
	count := int(n.observes.Add(1))
	if n.observe != nil {
		return n.observe(count)
	}
	o := *n.observation
	o.Ownership = maps.Clone(n.observation.Ownership)
	return &o, nil
}
func (n *connectNative) GetEndpoint(context.Context, string, int) (*native.Endpoint, error) {
	count := int(n.endpoints.Add(1))
	if n.endpoint != nil {
		return n.endpoint(count)
	}
	return &native.Endpoint{URL: "http://127.0.0.1:49983", Headers: map[string]string{"X-Native-Route": "fake-route"}}, nil
}
func (n *connectNative) RenewExpiration(context.Context, string, time.Time) (*native.RenewExpirationResult, error) {
	n.mutations.Add(1)
	return nil, errors.New("unexpected unconditional renewal")
}
func (n *connectNative) ResumeSandbox(context.Context, string) error {
	n.mutations.Add(1)
	return errors.New("unexpected resume")
}
func (n *connectNative) PauseSandbox(context.Context, string) error {
	n.mutations.Add(1)
	return errors.New("unexpected pause")
}
func (n *connectNative) DeleteSandbox(context.Context, string) error { n.mutations.Add(1); return nil }

type connectProbe struct {
	*fakeInitializer
	calls atomic.Int32
	fn    func(context.Context, adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error)
}

func (p *connectProbe) Probe(ctx context.Context, r adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
	p.calls.Add(1)
	if p.fn != nil {
		return p.fn(ctx, r)
	}
	return &adapter.EnvdInitResult{EnvdVersion: r.ExpectedEnvdVersion}, nil
}

type connectAdmission struct {
	*adapter.MemoryAdmissionController
	opens, closes atomic.Int32
	onOpen        func() error
}

func (a *connectAdmission) Close(ctx context.Context, id string) error {
	a.closes.Add(1)
	return a.MemoryAdmissionController.Close(ctx, id)
}
func (a *connectAdmission) CloseAndDrain(ctx context.Context, id string) error {
	return a.Close(ctx, id)
}
func (a *connectAdmission) Open(ctx context.Context, r adapter.AdmissionRecord) error {
	a.opens.Add(1)
	if a.onOpen != nil {
		if err := a.onOpen(); err != nil {
			return err
		}
	}
	return a.MemoryAdmissionController.Open(ctx, r)
}

type connectFixture struct {
	n *connectNative
	p *connectProbe
	a *connectAdmission
	h *adapter.Handler
}

func newConnectFixture(t *testing.T, enabled bool, change func(*connectFixture)) *connectFixture {
	t.Helper()
	cfg := newHarness(t, harnessOpts{}).cfg
	expiry := time.Now().Add(time.Hour)
	meta := map[string]string{rules.MetaKeyManaged: "true", rules.MetaKeySchema: rules.MetaSchemaV1,
		rules.MetaKeyAdapterID: testAdapterID, rules.MetaKeyHMACKeyVersion: testKeyVersion, rules.MetaKeyRevision: "tpl-base.rev-1"}
	sbx := &native.Sandbox{ID: "sbx-1", CreatedAt: time.Unix(100, 0), ExpiresAt: &expiry, Metadata: meta, Status: native.SandboxStatus{State: native.StateRunning}}
	f := &connectFixture{n: &connectNative{sandbox: sbx, observation: &native.PauseObservation{Protocol: native.LifecycleProtocol, SandboxID: "sbx-1", Namespace: "ns", UID: "uid", Generation: 7,
		ExpiresAt: &expiry, State: native.StateRunning, DesiredState: "Running", Ownership: maps.Clone(meta)}},
		p: &connectProbe{fakeInitializer: &fakeInitializer{}}, a: &connectAdmission{MemoryAdmissionController: adapter.NewMemoryAdmissionController()}}
	// Model the trusted create/init Open in this process, bypassing connect counters.
	_ = f.a.MemoryAdmissionController.Open(context.Background(), trustedConnectRecord(f))
	if change != nil {
		change(f)
	}
	h, err := adapter.New(adapter.Options{Config: cfg, Native: f.n, Initializer: f.p, Admission: f.a, NativePrototype: enabled,
		ReadinessTimeout: 100 * time.Millisecond, ReadinessPollInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	return f
}
func connectCall(f *connectFixture, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/compat/e2b/v2/sandboxes/sbx-1/connect", strings.NewReader(body))
	r.Header.Set("X-API-KEY", testAdapterAPIKey)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}
func checkConnect(t *testing.T, f *connectFixture, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status=%d want=%d body=%s", w.Code, want, w.Body.String())
	}
	if want == 503 && w.Header().Get("Should-Retry") != "false" {
		t.Fatal("503 allows replay")
	}
	if f.n.mutations.Load() != 0 || len(f.p.Calls()) != 0 {
		t.Fatal("connect performed a mutation or init")
	}
}
func TestConnectReadonlyHTTPRegression(t *testing.T) {
	f := newConnectFixture(t, true, nil)
	w := connectCall(f, `{}`)
	checkConnect(t, f, w, 200)
	var result map[string]string
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result["sandboxID"] != "sbx-1" || result["templateID"] != "tpl-base" || result["envdVersion"] != "0.1.4" {
		t.Fatal("wrong SDK session")
	}
	cfg := newHarness(t, harnessOpts{}).cfg
	d, _ := rules.NewTokenDeriver(cfg.HMACKey, testKeyVersion, testAdapterID)
	token, _ := d.Derive("sbx-1")
	if result["envdAccessToken"] != token || f.a.opens.Load() != 0 || f.n.observes.Load() != 3 || f.n.endpoints.Load() != 2 {
		t.Fatal("readiness/admission/token ordering incomplete")
	}
	open, _ := f.a.IsOpen(context.Background(), "sbx-1")
	if !open {
		t.Fatal("trusted admission lost")
	}
}
func TestConnectDefaultOffAndStrictRequest(t *testing.T) {
	f := newConnectFixture(t, false, nil)
	checkConnect(t, f, connectCall(f, `{}`), 501)
	if f.n.observes.Load() != 0 || f.p.calls.Load() != 0 {
		t.Fatal("default-off performed work")
	}
	for _, body := range []string{"", `null`, `[]`, `true`, `{} {}`, `{"timeout":1,"timeout":2}`, `{"unknown":1}`, `{"timeout":null}`, `{"timeout":false}`, `{"timeout":"10"}`, `{"timeout":1.0}`, `{"timeout":0}`, `{"timeout":-1}`, `{"timeout":3601}`, `{"timeout":9223372036854775808}`, `{"memory":false}`, `{"memory":null}`, `{"memory":"true"}`, `{"memory":1}`} {
		t.Run(body, func(t *testing.T) {
			f := newConnectFixture(t, true, nil)
			checkConnect(t, f, connectCall(f, body), 400)
			if f.n.observes.Load() != 0 || f.a.opens.Load() != 0 {
				t.Fatal("bad request observed native")
			}
		})
	}
	for _, body := range []string{`{"timeout":1}`, `{"timeout":59}`, `{"timeout":300}`, `{"memory":true}`, `{"timeout":59,"memory":true}`} {
		f := newConnectFixture(t, true, nil)
		checkConnect(t, f, connectCall(f, body), 200)
	}
}
func TestConnectStateAndMissingConditionalRenew(t *testing.T) {
	for _, tc := range []struct {
		state  native.State
		status int
	}{
		{native.StatePending, 409}, {native.StatePausing, 409}, {native.StateResuming, 409}, {native.StatePaused, 503}, {native.StateFailed, 503}, {native.StateUnknown, 503}, {native.StateStopping, 503}, {native.StateTerminated, 404},
	} {
		t.Run(string(tc.state), func(t *testing.T) {
			f := newConnectFixture(t, true, func(f *connectFixture) { f.n.sandbox.Status.State = tc.state })
			checkConnect(t, f, connectCall(f, `{}`), tc.status)
			if f.a.opens.Load() != 0 {
				t.Fatal("nonready opened")
			}
		})
	}
	for _, what := range []string{"expired", "scope", "short", "missing expiry", "old server"} {
		t.Run(what, func(t *testing.T) {
			want := 503
			f := newConnectFixture(t, true, func(f *connectFixture) {
				switch what {
				case "expired":
					v := time.Now().Add(-time.Second)
					f.n.sandbox.ExpiresAt = &v
					want = 404
				case "scope":
					f.n.sandbox.Metadata[rules.MetaKeyAdapterID] = "other"
					want = 404
				case "short":
					v := time.Now().Add(30 * time.Second)
					f.n.sandbox.ExpiresAt = &v
					f.n.observation.ExpiresAt = &v
				case "missing expiry":
					f.n.sandbox.ExpiresAt = nil
				case "old server":
					f.n.observe = func(int) (*native.PauseObservation, error) {
						return nil, &native.CallError{Outcome: native.OutcomeDefiniteFailure, HTTPStatus: 404}
					}
				}
			})
			checkConnect(t, f, connectCall(f, `{}`), want)
			if f.a.opens.Load() != 0 {
				t.Fatal("unsupported opened")
			}
		})
	}
}
func TestConnectObservationChangesFailClosed(t *testing.T) {
	for _, phase := range []int{1, 2, 3} {
		for _, what := range []string{"uid", "namespace", "generation", "expiry", "ownership", "paused", "unknown", "deleting", "released", "checkpoint", "protocol", "nil", "error"} {
			t.Run(what+string(rune('0'+phase)), func(t *testing.T) {
				f := newConnectFixture(t, true, nil)
				f.n.observe = func(i int) (*native.PauseObservation, error) {
					o := *f.n.observation
					o.Ownership = maps.Clone(o.Ownership)
					if i != phase {
						return &o, nil
					}
					switch what {
					case "uid":
						o.UID = "replacement"
					case "namespace":
						o.Namespace = "replacement"
					case "generation":
						o.Generation++
					case "expiry":
						v := o.ExpiresAt.Add(time.Second)
						o.ExpiresAt = &v
					case "ownership":
						o.Ownership[rules.MetaKeyAdapterID] = "other"
					case "paused":
						o.State = native.StatePaused
					case "unknown":
						o.State = native.StateUnknown
					case "deleting":
						o.Deleting = true
					case "released":
						o.Released = true
					case "checkpoint":
						v := "sha256:bad"
						o.CheckpointIdentity = &v
					case "protocol":
						o.Protocol = "future"
					case "nil":
						return nil, nil
					case "error":
						return nil, errors.New("observer unavailable")
					}
					return &o, nil
				}
				w := connectCall(f, `{}`)
				// The first authoritative snapshot anchors UID/generation; subsequent
				// snapshots must match it. These fields are not guessed from public GET.
				if phase == 1 && (what == "uid" || what == "namespace" || what == "generation") {
					checkConnect(t, f, w, 503)
				} else if phase == 1 && what == "ownership" {
					checkConnect(t, f, w, 404)
				} else if phase == 1 && what == "deleting" {
					checkConnect(t, f, w, 409)
				} else {
					checkConnect(t, f, w, 503)
				}
				if phase == 3 {
					open, _ := f.a.IsOpen(context.Background(), "sbx-1")
					if open {
						t.Fatal("changed proof left admission open")
					}
				}
			})
		}
	}
}
func TestConnectAlreadyOpenPreservesAdmissionAndFailureCloses(t *testing.T) {
	f := newConnectFixture(t, true, nil)
	_ = f.a.MemoryAdmissionController.Open(context.Background(), trustedConnectRecord(f))
	checkConnect(t, f, connectCall(f, `{}`), 200)
	if f.a.opens.Load() != 0 || f.a.closes.Load() != 0 {
		t.Fatal("running stream admission was needlessly changed")
	}
	for _, kind := range []string{"probe", "endpoint", "route changed", "closed", "deadline"} {
		t.Run(kind, func(t *testing.T) {
			f := newConnectFixture(t, true, func(f *connectFixture) {
				switch kind {
				case "probe":
					f.p.fn = func(context.Context, adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
						return nil, errors.New("lost auth")
					}
				case "endpoint":
					f.n.endpoint = func(int) (*native.Endpoint, error) { return nil, errors.New("missing route") }
				case "route changed":
					f.n.endpoint = func(i int) (*native.Endpoint, error) {
						return &native.Endpoint{URL: "http://127.0.0.1:49983", Headers: map[string]string{"route": string(rune('0' + i))}}, nil
					}
				case "closed":
					_ = f.a.Close(context.Background(), "sbx-1")
				case "deadline":
					f.p.fn = func(ctx context.Context, _ adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
						<-ctx.Done()
						return nil, ctx.Err()
					}
				}
			})
			checkConnect(t, f, connectCall(f, `{}`), 503)
			open, _ := f.a.IsOpen(context.Background(), "sbx-1")
			if open {
				t.Fatal("failure admitted session")
			}
		})
	}
}

func TestConnectLifecycleGateAndAuthOrder(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	f := newConnectFixture(t, true, nil)
	f.p.fn = func(ctx context.Context, r adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &adapter.EnvdInitResult{EnvdVersion: r.ExpectedEnvdVersion}, nil
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- connectCall(f, `{}`) }()
	<-entered
	checkConnect(t, f, connectCall(f, `{}`), 409)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"DELETE", "/compat/e2b/sandboxes/sbx-1", 503},
		{"POST", "/compat/e2b/sandboxes/sbx-1/pause", 503},
		{"POST", "/compat/e2b/v2/sandboxes/sbx-2/connect", 404},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		r.Header.Set("X-API-KEY", testAdapterAPIKey)
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		checkConnect(t, f, w, tc.status)
	}
	r := httptest.NewRequest("POST", "/compat/e2b/v2/sandboxes/sbx-1/connect", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	checkConnect(t, f, w, 401)
	close(release)
	checkConnect(t, f, <-done, 200)
	f.p.fn = nil
	checkConnect(t, f, connectCall(f, `{}`), 200) // gate is released, with no retained lock entry
}
func TestConnectBudgetStartsBeforeNativeRead(t *testing.T) {
	f := newConnectFixture(t, true, nil)
	f.n.get = func() (*native.Sandbox, error) { time.Sleep(60 * time.Millisecond); return f.n.sandbox, nil }
	f.p.fn = func(ctx context.Context, _ adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 60*time.Millisecond {
			t.Error("request budget restarted after native read")
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	checkConnect(t, f, connectCall(f, `{}`), 503)
}

func TestConnectNeverReopensClosedOrUnknownAdmission(t *testing.T) {
	for _, mode := range []string{"explicit close", "unknown after restart"} {
		t.Run(mode, func(t *testing.T) {
			f := newConnectFixture(t, true, nil)
			if mode == "explicit close" {
				_ = f.a.Close(context.Background(), "sbx-1")
			} else {
				f.a.MemoryAdmissionController = adapter.NewMemoryAdmissionController()
			}
			checkConnect(t, f, connectCall(f, `{}`), 503)
			checkConnect(t, f, connectCall(f, `{}`), 503)
			if f.a.opens.Load() != 0 {
				t.Fatal("connect cleared closed/unknown fence")
			}
		})
	}
}
func TestConnectConcurrentCloseWinsWithoutOpen(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	f := newConnectFixture(t, true, nil)
	f.p.fn = func(ctx context.Context, r adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &adapter.EnvdInitResult{EnvdVersion: r.ExpectedEnvdVersion}, nil
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- connectCall(f, `{}`) }()
	<-entered
	if err := f.a.CloseAndDrain(context.Background(), "sbx-1"); err != nil {
		t.Fatal(err)
	}
	close(release)
	checkConnect(t, f, <-done, 503)
	if f.a.opens.Load() != 0 {
		t.Fatal("concurrent Close was overwritten by Open")
	}
	open, _ := f.a.IsOpen(context.Background(), "sbx-1")
	if open {
		t.Fatal("close denial lost")
	}
}

func TestConnectCloseAfterInitialAdmissionCheckWins(t *testing.T) {
	f := newConnectFixture(t, true, nil)
	f.n.observe = func(i int) (*native.PauseObservation, error) {
		if i == 3 {
			_ = f.a.CloseAndDrain(context.Background(), "sbx-1")
		}
		o := *f.n.observation
		return &o, nil
	}
	checkConnect(t, f, connectCall(f, `{}`), 503)
	if f.a.opens.Load() != 0 {
		t.Fatal("late close was overwritten")
	}
}

// Unit fixtures model the same-process trusted init record. Production records
// are populated only by the normal create/init path and serving router Open.
func trustedConnectRecord(f *connectFixture) adapter.AdmissionRecord {
	o, s := f.n.observation, f.n.sandbox
	return adapter.AdmissionRecord{SandboxID: s.ID, TemplateRevision: "tpl-base.rev-1", EnvdVersion: "0.1.4", Initialized: true,
		NativeIdentity: &adapter.EnvdIdentity{Namespace: o.Namespace, UID: o.UID, Generation: o.Generation, CreatedAt: s.CreatedAt, ExpiresAt: *o.ExpiresAt, AdapterID: testAdapterID, HMACKeyVersion: testKeyVersion}}
}
