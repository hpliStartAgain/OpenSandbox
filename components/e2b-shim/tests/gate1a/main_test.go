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

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/internal/fakeenvd"
	"github.com/alibaba/opensandbox/e2b-shim/internal/fakenative"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func settings(t *testing.T, base string) string {
	t.Helper()
	t.Setenv("E10_NATIVE_API_KEY", "test-native-key")
	t.Setenv("E10_ADAPTER_KEY", "test-adapter-key")
	t.Setenv("E10_HMAC_KEY", "test-hmac-key")
	t.Setenv("E2B_SHIM_NATIVE_API_URL", "invalid-ambient-override")
	t.Setenv("E2B_SHIM_ADAPTER_API_KEY", "unrelated")
	body := fmt.Sprintf(`{
        "native_api_url":%q, "compat_prefix":"/compat/e2b/",
        "adapter_id":"e10-test", "domain":"osep0027.invalid", "hmac_key_version":"v1",
        "timeout_max_seconds":3600,
        "templates":[{"template_id":"base","native_template_id":"native-base","revision":"e10",
                      "expected_envd_version":"0.8.0","default_user":"user"}],
        "adapter_api_key":{"env":"E10_ADAPTER_KEY"}, "native_api_key":{"env":"E10_NATIVE_API_KEY"},
        "hmac_key":{"env":"E10_HMAC_KEY"}
    }`, base)
	path := filepath.Join(t.TempDir(), "shim.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func listener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestFailureReportsOnlyTheStage(t *testing.T) {
	for _, tc := range []struct {
		err     error
		code    int
		message string
	}{
		{errors.New("private"), 1, "serve failed"},
		{errArguments, 2, "invalid arguments"},
		{errConfiguration, 3, "invalid configuration"},
		{&net.OpError{Op: "listen", Err: errors.New("private address")}, 4, "listener bind failed"},
		{errSetup, 5, "handler setup failed"},
		{errors.Join(context.DeadlineExceeded, errors.New("private")), 6, "shutdown incomplete"},
	} {
		code, message := failure(tc.err)
		if code != tc.code || message != tc.message {
			t.Errorf("unexpected diagnostic for exit code %d", tc.code)
		}
	}
}

func TestOnlyServeOnDistinctLoopbackPorts(t *testing.T) {
	file := settings(t, "http://127.0.0.1:18080/v1")
	remote := settings(t, "http://example.invalid/v1")
	const a, b = "127.0.0.1:19000", "127.0.0.1:19001"
	for _, args := range [][]string{
		nil, {"adapter"}, {"router"}, {"serve"}, {"serve", "--unknown"},
		{"serve", "--config", file, "--listen", a, "--router-listen", b, "extra"},
		{"serve", "--config", file, "--listen", a, "--router-listen", a},
		{"serve", "--config", file, "--listen", "0.0.0.0:19000", "--router-listen", b},
		{"serve", "--config", file, "--listen", a, "--router-listen", "example.invalid:19001"},
		{"serve", "--config", file, "--listen", a, "--router-listen", "127.0.0.1:80"},
		{"serve", "--config", remote, "--listen", a, "--router-listen", b},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := run(ctx, args)
		cancel()
		if err == nil {
			t.Errorf("accepted invalid args %v", args)
		}
	}
}

func TestSecondBindFailureReleasesFirstPort(t *testing.T) {
	file := settings(t, "http://127.0.0.1:18080/v1")
	first, busy := listener(t), listener(t)
	addr := first.Addr().String()
	first.Close()
	err := run(t.Context(), []string{"serve", "--config", file, "--listen", addr, "--router-listen", busy.Addr().String()})
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "listen" || op.Addr.String() != busy.Addr().String() {
		t.Fatal("expected bind failure at the router listener")
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}

func TestListenerFailureStopsBothRoles(t *testing.T) {
	cfg, err := config.Load(config.Source{Path: settings(t, "http://127.0.0.1:18080/v1"), LookupEnv: labEnv})
	if err != nil {
		t.Fatal(err)
	}
	control, data := listener(t), listener(t)
	data.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := serve(ctx, cfg, control, data); err == nil || ctx.Err() != nil {
		t.Fatal("failed listener did not stop the lab promptly")
	}
	if err := control.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("adapter listener was left open")
	}
}

func TestHealthDoesNotCleanOrRedirectOtherPaths(t *testing.T) {
	var path string
	h := withHealth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { path = r.URL.EscapedPath() }))
	for _, target := range []string{"/files/a%2Fb", "/a/../healthz", "//healthz", "/%68ealthz"} {
		path = ""
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", target, nil))
		if path != target {
			t.Errorf("path %q, want %q", path, target)
		}
	}
}

func startLab(t *testing.T, nativeURL string) (client *http.Client, control, router string, stop func() error) {
	t.Helper()
	// Reserve two distinct addresses, then give the verifier's actual
	// command-line entrypoint both ports to bind.
	file := settings(t, nativeURL)
	api, data := listener(t), listener(t)
	control = "http://" + api.Addr().String()
	router = "http://" + data.Addr().String()
	args := []string{"serve", "--config", file, "--listen", api.Addr().String(), "--router-listen", data.Addr().String()}
	api.Close()
	data.Close()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var runErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		runErr = run(ctx, args)
	}()
	stop = func() error {
		t.Helper()
		cancel()
		select {
		case <-done:
			return runErr
		case <-time.After(5 * time.Second):
			t.Fatal("listeners exceeded the verifier's stop deadline")
			return nil
		}
	}
	t.Cleanup(func() { _ = stop() })

	// The client must outlive server cancellation. A shared request
	// context would hide a listener that never closes its active stream.
	client = &http.Client{Timeout: 8 * time.Second}
	ready, release := context.WithTimeout(t.Context(), 5*time.Second)
	defer release()
	for {
		probe, err := http.NewRequestWithContext(ready, "GET", control+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := client.Do(probe); err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatal("adapter liveness failed")
			}
			break
		}
		select {
		case <-done:
			t.Fatal("lab exited during startup")
		case <-ready.Done():
			t.Fatal("adapter listener did not start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	return client, control, router, stop
}

func TestCreateStreamAndDeleteShareAdmission(t *testing.T) {
	exerciseLab(t, false)
}

type readinessProbe struct {
	t        *testing.T
	want     time.Duration
	deadline time.Time
	opened   bool
}

func (p *readinessProbe) Initialize(ctx context.Context, req adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
	p.t.Helper()
	deadline, ok := ctx.Deadline()
	left := time.Until(deadline)
	if !ok || left < p.want-time.Second || left > p.want {
		p.t.Errorf("readiness deadline left %v, want %v", left, p.want)
	}
	p.deadline = deadline
	return &adapter.EnvdInitResult{EnvdVersion: req.ExpectedEnvdVersion}, nil
}

func (p *readinessProbe) Open(ctx context.Context, _ adapter.AdmissionRecord) error {
	p.t.Helper()
	if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(p.deadline) {
		p.t.Error("initialization and admission must share the readiness budget")
	}
	p.opened = true
	return nil
}

func (p *readinessProbe) Close(context.Context, string) error { return nil }

func TestReadinessBudgetAndDefaultLifetime(t *testing.T) {
	for _, tc := range []struct {
		name    string
		factory func(adapter.Options) (*adapter.Handler, error)
		want    time.Duration
		caller  time.Duration
	}{
		{"lab", newLabAdapter, 165 * time.Second, 0},
		{"package-default", adapter.New, 30 * time.Second, 0},
		{"caller-deadline", newLabAdapter, 5 * time.Second, 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := fakenative.New(fakenative.Config{APIKey: "test-native-key", BasePath: "/v1",
				DefaultTemplates: []fakenative.TemplateSpec{{ID: "native-base", Ready: true, InitialState: native.StateRunning}}})
			backend.SetEndpoint("sbx-1", adapter.EnvdPort, native.Endpoint{URL: "http://127.0.0.1:49983"})
			server := httptest.NewServer(backend.Handler())
			t.Cleanup(server.Close)
			cfg, err := config.Load(config.Source{Path: settings(t, server.URL+"/v1"), LookupEnv: labEnv})
			if err != nil {
				t.Fatal(err)
			}
			client, err := native.NewClient(native.ClientConfig{BaseURL: cfg.NativeAPIURL, APIKey: cfg.NativeAPIKey})
			if err != nil {
				t.Fatal(err)
			}
			probe := &readinessProbe{t: t, want: tc.want}
			handler, err := tc.factory(adapter.Options{Config: cfg, Native: client, Initializer: probe, Admission: probe})
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			if tc.caller != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.caller)
				defer cancel()
			}
			request := httptest.NewRequestWithContext(ctx, "POST", "/compat/e2b/v2/sandboxes", strings.NewReader(`{"templateID":"base"}`))
			request.Header.Set("X-API-KEY", "test-adapter-key")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusCreated || !probe.opened {
				t.Fatalf("create status %d, admission opened %t", response.Code, probe.opened)
			}
			allocated, ok := backend.GetSandboxSnapshot("sbx-1")
			if !ok || allocated.ExpiresAt == nil || allocated.ExpiresAt.Sub(allocated.CreatedAt) != 300*time.Second {
				t.Fatal("readiness experiment changed the default native lifetime")
			}
			if backend.Stats().Create != 1 {
				t.Fatal("create mutation was replayed")
			}
		})
	}
}

func TestShutdownWithActiveStream(t *testing.T) {
	exerciseLab(t, true)
}

func exerciseLab(t *testing.T, shutdown bool) {
	t.Helper()
	daemon := fakeenvd.New(fakeenvd.Config{})
	streamClosed := make(chan struct{})
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			close(streamClosed)
			return
		}
		daemon.ServeHTTP(w, r)
	}))
	t.Cleanup(guest.Close)
	backend := fakenative.New(fakenative.Config{APIKey: "test-native-key", BasePath: "/v1",
		DefaultTemplates: []fakenative.TemplateSpec{{ID: "native-base", Ready: true, InitialState: native.StateRunning}}})
	backend.SetEndpoint("sbx-1", adapter.EnvdPort, native.Endpoint{URL: guest.URL})
	// Hold back the native mutation. A separate admission controller
	// could only end the stream after observing deletion on a later read.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			select {
			case <-streamClosed:
			case <-time.After(2 * time.Second):
				t.Error("stream still open before native delete")
			}
		}
		backend.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client, control, router, stop := startLab(t, server.URL+"/v1")
	request := func(method, target, body string, headers http.Header, status int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if headers != nil {
			req.Header = headers.Clone()
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != status {
			resp.Body.Close()
			t.Fatalf("%s %s status %d, want %d", method, req.URL.Path, resp.StatusCode, status)
		}
		return resp
	}
	for _, base := range []string{control, router} {
		request("GET", base+"/healthz", "", nil, 200).Body.Close()
		request("POST", base+"/healthz", "", nil, 405).Body.Close()
	}
	const payload = `{"templateID":"base","envVars":{"MARK":"lab"}}`
	key := http.Header{"X-Api-Key": {"test-adapter-key"}, "Content-Type": {"application/json"}}
	request("POST", control+"/v2/sandboxes", payload, key, 404).Body.Close()
	url := control + "/compat/e2b/v2/sandboxes"
	request("POST", url, payload, nil, 401).Body.Close()
	if backend.Stats().Create != 0 {
		t.Fatal("unexpected allocation")
	}
	resp := request("POST", url, payload, key, 201)
	var created struct{ SandboxID, EnvdAccessToken string }
	err := json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if err != nil || created.SandboxID != "sbx-1" || created.EnvdAccessToken == "" || daemon.EnvVars()["MARK"] != "lab" {
		t.Fatal("create did not initialize the expected daemon")
	}
	headers := http.Header{"E2b-Sandbox-Id": {created.SandboxID}, "E2b-Sandbox-Port": {"49983"}}
	request("GET", router+"/metrics", "", headers, 401).Body.Close()
	headers.Set("X-Access-Token", created.EnvdAccessToken)
	request("GET", router+"/metrics", "", headers, 200).Body.Close()
	stream := request("GET", router+"/stream", "", headers, 200)
	defer stream.Body.Close()
	if shutdown {
		started := time.Now()
		err := stop()
		elapsed := time.Since(started)
		if !errors.Is(err, context.DeadlineExceeded) || elapsed < 3*time.Second || elapsed >= 5*time.Second {
			t.Fatalf("expected forced shutdown after the drain interval, elapsed %v", elapsed)
		}
		var timeout net.Error
		if _, err := stream.Body.Read(make([]byte, 1)); err == nil || errors.Is(err, context.Canceled) ||
			(errors.As(err, &timeout) && timeout.Timeout()) {
			t.Fatal("stream did not close independently of client cancellation or timeout")
		}
		select {
		case <-streamClosed:
		case <-time.After(time.Second):
			t.Fatal("envd request remained active")
		}
		if backend.Stats().Delete != 0 {
			t.Fatal("stopping the lab deleted a sandbox")
		}
		t.Logf("active stream interrupted in %v", elapsed)
		return
	}
	request("DELETE", control+"/compat/e2b/sandboxes/"+created.SandboxID, "", key, 204).Body.Close()
	request("GET", router+"/metrics", "", headers, 502).Body.Close()
	if s := backend.Stats(); s.Create != 1 || s.Delete != 1 || s.ActiveSandboxes != 0 {
		t.Fatal("wrong lifecycle counts")
	}
	if err := stop(); err != nil {
		t.Fatal("idle lab did not stop cleanly")
	}
}
