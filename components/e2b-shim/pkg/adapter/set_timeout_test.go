// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"context"
	"encoding/json"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/envdinit"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// This fixture models REST observations, not a Running/UID CAS contract.
type timeoutHTTP struct {
	mu                           sync.Mutex
	state, mode, token, endpoint string
	metadata                     map[string]string
	created, expires, now, sent  time.Time
	gets, renews, probes, inits  int
	postReads                    int
	sequence                     []string
	transition                   time.Time
	beforeRenew, continueRenew   chan struct{}
	cfg                          *config.Config
	handler                      *adapter.Handler
}

func newTimeoutHTTP(t *testing.T, enabled bool, mode string) *timeoutHTTP {
	t.Helper()
	f := &timeoutHTTP{state: "Running", mode: mode, now: time.Now().UTC(), created: time.Now().UTC().Add(-time.Hour)}
	f.expires = f.now.Add(300 * time.Second).Truncate(time.Second)
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != "GET" || r.URL.Path != "/route/metrics" {
			if r.URL.Path == "/init" || r.URL.Path == "/route/init" {
				f.inits++
			}
			w.WriteHeader(404)
			return
		}
		f.probes++
		if f.mode == "spent" {
			f.now = f.now.Add(2 * time.Second)
		}
		if r.Header.Get("OpenSandbox-Ingress-To") != "fixture-route" {
			w.WriteHeader(403)
			return
		}
		if f.mode == "wrong-token" || (f.mode != "lost-auth" && r.Header.Get("X-Access-Token") != f.token) {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
	}))
	t.Cleanup(guest.Close)
	f.endpoint = guest.URL + "/route"
	backend := httptest.NewServer(http.HandlerFunc(f.serveNative))
	t.Cleanup(backend.Close)
	env := map[string]string{"E2B_SHIM_NATIVE_API_URL": backend.URL + "/v1", "E2B_SHIM_ADAPTER_ID": "timeout-fixture", "E2B_SHIM_HMAC_KEY_VERSION": "v1", "E2B_SHIM_TIMEOUT_MAX_SECONDS": "3600", "E2B_SHIM_ADAPTER_API_KEY": "fixture-adapter", "E2B_SHIM_NATIVE_API_KEY": "fixture-native", "E2B_SHIM_HMAC_KEY": "fixture-hmac", "E2B_SHIM_TEMPLATES": `[{"template_id":"base","native_template_id":"native","revision":"rev-1","default_user":"user","expected_envd_version":"0.8.0","timeout_max_seconds":600}]`}
	var err error
	f.cfg, err = config.Load(config.Source{LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
	if err != nil {
		t.Fatal(err)
	}
	f.metadata, err = rules.EncodeSandboxMetadata(rules.MetadataEncodeInput{AdapterID: f.cfg.AdapterID, Revision: "rev-1", HMACKeyVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	d, err := rules.NewTokenDeriver(f.cfg.HMACKey, "v1", f.cfg.AdapterID)
	if err != nil {
		t.Fatal(err)
	}
	f.token, err = d.Derive("sbx-timeout")
	if err != nil {
		t.Fatal(err)
	}
	client, err := native.NewClient(native.ClientConfig{BaseURL: f.cfg.NativeAPIURL, APIKey: f.cfg.NativeAPIKey, ReadMaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	adm := adapter.NewMemoryAdmissionController()
	if mode != "closed" {
		if err := adm.Open(context.Background(), adapter.AdmissionRecord{SandboxID: "sbx-timeout", TemplateRevision: "rev-1", EnvdVersion: "0.8.0", Initialized: true}); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "unowned" {
		f.metadata[rules.MetaKeyAdapterID] = "another-adapter"
	}
	if mode == "missing-revision" {
		delete(f.metadata, rules.MetaKeyRevision)
	}
	f.handler, err = adapter.New(adapter.Options{Config: f.cfg, Native: client, Initializer: envdinit.New(nil), Admission: adm, PositiveTimeout: enabled, TimeoutReadiness: adapter.NewEnvdReadiness(nil), ReadinessTimeout: 200 * time.Millisecond, ReadinessPollInterval: 5 * time.Millisecond, Clock: func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *timeoutHTTP) serveNative(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("OPEN-SANDBOX-API-KEY") != "fixture-native" {
		w.WriteHeader(401)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/sbx-timeout":
		f.gets++
		if f.mode == "absent" {
			w.WriteHeader(404)
			return
		}
		if f.mode == "backend" || (f.mode == "post-get-failure" && f.renews > 0) {
			w.WriteHeader(503)
			return
		}
		if f.gets == 2 {
			switch f.mode {
			case "pre-pause":
				f.state = "Paused"
			case "pre-expiry":
				f.expires = f.now.Add(-time.Second)
			case "pre-extend":
				f.expires = f.expires.Add(time.Hour)
			case "pre-shorten":
				f.expires = f.now.Add(10 * time.Second)
			case "pre-recreate":
				f.created = f.created.Add(time.Second)
			}
		}
		state, id, created, expires, metadata, transition := f.state, "sbx-timeout", f.created, f.expires, maps.Clone(f.metadata), f.transition
		if f.renews > 0 && len(f.sequence) > 0 {
			index := min(f.postReads, len(f.sequence)-1)
			f.postReads++
			state = f.sequence[index]
			if f.mode == "pending-slowread" && f.postReads > 1 {
				f.mu.Unlock()
				<-r.Context().Done()
				f.mu.Lock()
				return
			}
			if state == "Pending" {
				switch f.mode {
				case "pending-created":
					created = created.Add(time.Second)
				case "pending-scope":
					metadata[rules.MetaKeyAdapterID] = "another-adapter"
				case "pending-revision":
					metadata[rules.MetaKeyRevision] = "unknown-revision"
				case "pending-expiry":
					expires = expires.Add(time.Second)
				case "pending-id":
					id = "different-id"
				case "pending-transition":
					transition = transition.Add(time.Second)
				case "pending-expired":
					f.now = f.sent.Truncate(time.Second)
				}
			}
		}
		var expiry any = expires
		if f.mode == "pending-null-expiry" && state == "Pending" {
			expiry = nil
		}
		wireStatus := map[string]any{"state": state}
		if !transition.IsZero() {
			wireStatus["lastTransitionAt"] = transition
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "status": wireStatus, "createdAt": created, "expiresAt": expiry, "metadata": metadata})
	case r.Method == "GET" && r.URL.Path == "/v1/sandboxes/sbx-timeout/endpoints/49983":
		_ = json.NewEncoder(w).Encode(map[string]any{"endpoint": f.endpoint, "headers": map[string]string{"OpenSandbox-Ingress-To": "fixture-route"}})
	case r.Method == "POST" && r.URL.Path == "/v1/sandboxes/sbx-timeout/renew-expiration":
		f.renews++
		if f.beforeRenew != nil {
			close(f.beforeRenew)
			f.mu.Unlock()
			<-f.continueRenew
			f.mu.Lock()
		}
		var b struct {
			ExpiresAt time.Time `json:"expiresAt"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			w.WriteHeader(400)
			return
		}
		f.sent = b.ExpiresAt
		if f.mode == "native-conflict" {
			w.WriteHeader(409)
			return
		}
		f.expires = b.ExpiresAt.Truncate(time.Second)
		switch f.mode {
		case "post-pause":
			f.state = "Paused"
		case "post-terminate":
			f.state = "Terminated"
		case "post-failed":
			f.state = "Failed"
		case "post-expiry":
			f.expires = f.now.Add(-time.Second)
		case "post-extend":
			f.expires = f.expires.Add(time.Hour)
		case "post-shorten":
			f.expires = f.expires.Add(-time.Second)
		case "post-recreate":
			f.created = f.created.Add(time.Second)
		case "post-auth":
			f.token = ""
		case "post-route":
			f.endpoint += "/new"
		case "echo-only":
			f.expires = b.ExpiresAt
		case "drop", "pending-drop":
			c, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				c.Close()
			}
			return
		}
		if f.mode == "bad-receipt" || f.mode == "pending-bad-receipt" {
			_, _ = io.WriteString(w, `{"expiresAt":null}`)
			return
		}
		if f.mode == "pending-wrong-receipt" {
			b.ExpiresAt = b.ExpiresAt.Add(time.Microsecond)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"expiresAt": b.ExpiresAt.Truncate(time.Microsecond)})
	default:
		w.WriteHeader(500)
	}
}

func (f *timeoutHTTP) request(t *testing.T, body string) *http.Response {
	t.Helper()
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/compat/e2b/sandboxes/sbx-timeout/timeout", strings.NewReader(body))
	req.Header.Set("X-API-KEY", "fixture-adapter")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func TestPositiveTimeoutHTTPFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/positive-timeout.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Body, Mode, State string
		Status, Renews          int
		Disabled                bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tt := range cases {
		t.Run(tt.Name, func(t *testing.T) {
			f := newTimeoutHTTP(t, !tt.Disabled, tt.Mode)
			if tt.State != "" {
				f.state = tt.State
			}
			res := f.request(t, tt.Body)
			if res.StatusCode != tt.Status {
				b, _ := io.ReadAll(res.Body)
				t.Fatalf("status=%d want=%d: %s", res.StatusCode, tt.Status, b)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.renews != tt.Renews || f.inits != 0 {
				t.Fatalf("renews=%d want=%d init=%d", f.renews, tt.Renews, f.inits)
			}
			if tt.Status == 204 {
				if res.ContentLength > 0 {
					t.Fatal("204 has body")
				}
				var b struct{ Timeout int64 }
				_ = json.Unmarshal([]byte(tt.Body), &b)
				if !f.sent.Equal(f.now.Add(time.Duration(b.Timeout)*time.Second).Truncate(time.Microsecond)) || !f.expires.Equal(f.sent.Truncate(time.Second)) {
					t.Fatal("deadline recomputed or persistence differs")
				}
				if f.probes != 4 || f.gets != 4 {
					t.Fatalf("probes=%d gets=%d", f.probes, f.gets)
				}
			}
			if tt.Status == 503 && res.Header.Get("Should-Retry") != "false" {
				t.Fatal("ambiguous failure permits replay")
			}
			if tt.Disabled && (f.gets != 0 || f.probes != 0) {
				t.Fatal("disabled profile contacted backend")
			}
		})
	}
}

func TestRenewalErrorCodeAndNoReplay(t *testing.T) {
	for _, tc := range []struct{ mode, code string }{
		{"drop", "timeout_outcome_ambiguous"},
		{"bad-receipt", "timeout_outcome_ambiguous"},
		{"post-failed", "timeout_applied_state_unconfirmed"},
		{"post-pause", "timeout_applied_state_unconfirmed"},
		{"post-terminate", "timeout_applied_state_unconfirmed"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newTimeoutHTTP(t, true, tc.mode)
			res := f.request(t, `{"timeout":59}`)
			var body struct {
				Code    string `json:"error_code"`
				Message string `json:"message"`
			}
			if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body.Code != tc.code || !strings.Contains(body.Message, "["+tc.code+"]") || res.Header.Get("Should-Retry") != "false" {
				t.Fatal("renewal outcome or replay policy missing from response")
			}
		})
	}
}

func TestPositiveTimeoutConcurrentAttemptDoesNotResetOrReplay(t *testing.T) {
	f := newTimeoutHTTP(t, true, "")
	f.beforeRenew = make(chan struct{})
	f.continueRenew = make(chan struct{})
	result := make(chan *http.Response, 1)
	go func() { result <- f.request(t, `{"timeout":60}`) }()
	<-f.beforeRenew
	second := f.request(t, `{"timeout":300}`)
	if second.StatusCode != 409 {
		t.Fatalf("concurrent=%d", second.StatusCode)
	}
	close(f.continueRenew)
	if first := <-result; first.StatusCode != 204 {
		t.Fatalf("first=%d", first.StatusCode)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.renews != 1 {
		t.Fatalf("renews=%d", f.renews)
	}
}

func TestPositiveTimeoutRestartDoesNotReplayAmbiguousRenew(t *testing.T) {
	f := newTimeoutHTTP(t, true, "drop")
	if r := f.request(t, `{"timeout":59}`); r.StatusCode != 503 {
		t.Fatalf("status=%d", r.StatusCode)
	}
	client, _ := native.NewClient(native.ClientConfig{BaseURL: f.cfg.NativeAPIURL, APIKey: f.cfg.NativeAPIKey})
	_, err := adapter.New(adapter.Options{Config: f.cfg, Native: client, Initializer: envdinit.New(nil), Admission: adapter.NewMemoryAdmissionController(), PositiveTimeout: true, TimeoutReadiness: adapter.NewEnvdReadiness(nil)})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.renews != 1 {
		t.Fatalf("renews=%d", f.renews)
	}
}

func TestPositiveTimeoutAuthenticationAndScopeBeforeNative(t *testing.T) {
	for _, tt := range []struct {
		path, key string
		status    int
	}{
		{"/compat/e2b/sandboxes/sbx-timeout/timeout", "", 401},
		{"/compat/e2b/sandboxes/a%2Fb/timeout", "fixture-adapter", 400},
	} {
		f := newTimeoutHTTP(t, true, "")
		srv := httptest.NewServer(f.handler)
		req, _ := http.NewRequest("POST", srv.URL+tt.path, strings.NewReader(`{"timeout":60}`))
		if tt.key != "" {
			req.Header.Set("X-API-KEY", tt.key)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		srv.Close()
		if res.StatusCode != tt.status {
			t.Fatalf("status=%d want=%d", res.StatusCode, tt.status)
		}
		f.mu.Lock()
		calls := f.gets + f.renews + f.probes
		f.mu.Unlock()
		if calls != 0 {
			t.Fatal("invalid/authentication request contacted backend")
		}
	}
}
