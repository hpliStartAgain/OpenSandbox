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
	t.Setenv("E2B_SHIM_NATIVE_API_URL", "http://example.invalid")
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

func TestCreateStreamAndDeleteShareAdmission(t *testing.T) {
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
	defer guest.Close()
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
	defer server.Close()
	cfg, err := config.Load(config.Source{Path: settings(t, server.URL+"/v1"), LookupEnv: labEnv})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NativeAPIURL != server.URL+"/v1" {
		t.Fatal("ambient override changed native URL")
	}
	api, data := listener(t), listener(t)
	control := "http://" + api.Addr().String()
	router := "http://" + data.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, api, data) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("listeners did not stop")
		}
	}()

	client := http.Client{Timeout: 5 * time.Second}
	request := func(method, target, body string, headers http.Header, status int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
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
	err = json.NewDecoder(resp.Body).Decode(&created)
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
	request("DELETE", control+"/compat/e2b/sandboxes/"+created.SandboxID, "", key, 204).Body.Close()
	request("GET", router+"/metrics", "", headers, 502).Body.Close()
	if s := backend.Stats(); s.Create != 1 || s.Delete != 1 || s.ActiveSandboxes != 0 {
		t.Fatal("wrong lifecycle counts")
	}
}
