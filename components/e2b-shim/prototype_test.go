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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/internal/fakeenvd"
	"github.com/alibaba/opensandbox/e2b-shim/internal/fakenative"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

// This test needs no new types in the input tree, so it is also frozen as a
// regression-first check: the pre-E12b normal CLI rejects --native-prototype.
func TestNativePrototypeFlagIsRecognized(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errOut bytes.Buffer
	code := run(ctx, []string{"serve", "--router-listen", "127.0.0.1:0", "--native-prototype"}, &out, &errOut, lookup(serveEnv("127.0.0.1:0")))
	if code != exitOK {
		t.Fatalf("native prototype CLI exit=%d stderr=%s", code, errOut.String())
	}
}
func TestRunNativePrototypePause(t *testing.T) {
	for _, sdk := range []bool{false, true} {
		name := "http"
		if sdk {
			name = "pinned-sdk"
		}
		t.Run(name, func(t *testing.T) {
			python := os.Getenv("E12B_SDK_PYTHON")
			if sdk && python == "" {
				t.Skip("set E12B_SDK_PYTHON to execute pinned SDK contract")
			}
			ended := make(chan struct{})
			daemon := fakeenvd.New(fakeenvd.Config{DataHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "ready\n")
				http.NewResponseController(w).Flush()
				<-r.Context().Done()
				close(ended)
			})})
			es := httptest.NewServer(daemon)
			defer es.Close()
			env := serveEnv("127.0.0.1:0")
			fn := fakenative.New(fakenative.Config{APIKey: env["E2B_SHIM_NATIVE_API_KEY"], BasePath: "/v1", DefaultTemplates: []fakenative.TemplateSpec{{ID: "native-base", Ready: true, InitialState: native.StateRunning}}})
			fn.SetEndpoint("*", adapter.EnvdPort, native.Endpoint{URL: es.URL})
			var mu sync.Mutex
			generations := map[string]int64{}
			var posts atomic.Int32
			ns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				prefix := "/v1/internal/e2b/sandboxes/"
				if !strings.HasPrefix(r.URL.Path, prefix) {
					fn.Handler().ServeHTTP(w, r)
					return
				}
				if r.Header.Get("OPEN-SANDBOX-API-KEY") != env["E2B_SHIM_NATIVE_API_KEY"] {
					w.WriteHeader(401)
					return
				}
				parts := strings.Split(strings.TrimPrefix(r.URL.Path, prefix), "/")
				if len(parts) != 2 {
					w.WriteHeader(404)
					return
				}
				id := parts[0]
				s, ok := fn.GetSandboxSnapshot(id)
				if !ok {
					w.WriteHeader(404)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				g := generations[id]
				if g == 0 {
					g = 7
					generations[id] = g
				}
				uid := "uid-" + id
				if r.Method == "GET" && parts[1] == "pause-state" {
					o := native.PauseObservation{Protocol: native.LifecycleProtocol, SandboxID: id, Namespace: "scope", UID: uid, Generation: g, ExpiresAt: s.ExpiresAt, State: s.Status.State, DesiredState: "Running", Ownership: s.Metadata}
					if s.Status.State == native.StatePaused {
						cp := "opaque-native-checkpoint-" + id
						o.DesiredState = "Paused"
						o.Released = true
						o.CheckpointIdentity = &cp
					}
					json.NewEncoder(w).Encode(o)
					return
				}
				if r.Method == "POST" && parts[1] == "pause" {
					posts.Add(1)
					var f native.PauseFence
					if json.NewDecoder(r.Body).Decode(&f) != nil || f.UID != uid || f.Namespace != "scope" || f.Generation != g || s.Status.State != native.StateRunning {
						w.WriteHeader(412)
						return
					}
					fn.SetState(id, native.StatePaused, "Suspended", "")
					generations[id]++
					json.NewEncoder(w).Encode(native.PauseReceipt{Protocol: native.LifecycleProtocol, SandboxID: id, Namespace: "scope", UID: uid, PreGeneration: g, Generation: g + 1})
					return
				}
				w.WriteHeader(404)
			}))
			defer ns.Close()
			env["E2B_SHIM_NATIVE_API_URL"] = ns.URL + "/v1"
			env["E2B_SHIM_TEMPLATES"] = `[{"template_id":"base","native_template_id":"native-base","revision":"base.rev-1","default_user":"user","expected_envd_version":"0.8.0"}]`
			ctx, cancel := context.WithCancel(context.Background())
			var out, errOut syncBuffer
			codes := make(chan int, 1)
			go func() {
				codes <- run(ctx, []string{"serve", "--router-listen", "127.0.0.1:0", "--native-prototype"}, &out, &errOut, lookup(env))
			}()
			defer func() {
				cancel()
				select {
				case code := <-codes:
					if code != 0 {
						t.Errorf("shutdown exit %d", code)
					}
				case <-time.After(15 * time.Second):
					t.Error("CLI shutdown timed out")
				}
			}()
			control := waitForListening(t, &errOut)
			data := waitForRoleListening(t, &errOut, "router")
			if sdk {
				script := `import sys,importlib.metadata
from e2b import Sandbox
assert importlib.metadata.version('e2b') == '2.62.1'
s=Sandbox.create(template='base',api_url=sys.argv[1]+'/compat/e2b',sandbox_url=sys.argv[2],api_key=sys.argv[3],http_version='1.1',retries=0,timeout=120)
assert s.pause() is True
assert s.pause() is False
try:
    s.pause(mode='filesystem')
except Exception as e:
    assert '400' in str(e) or 'Bad' in type(e).__name__, (type(e).__name__,str(e))
else:
    raise AssertionError('filesystem pause accepted')
s.kill()
print('e2b==2.62.1 normal create/pause True/pause False/reject filesystem/kill PASS')`
				cmd := exec.CommandContext(ctx, python, "-c", script, "http://"+control, "http://"+data, env["E2B_SHIM_ADAPTER_API_KEY"])
				cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
				raw, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("SDK: %v\n%s", err, raw)
				}
				t.Log(string(raw))
			} else {
				client := &http.Client{Timeout: 5 * time.Second}
				request := func(method, path, body string) *http.Response {
					req, _ := http.NewRequest(method, "http://"+control+"/compat/e2b"+path, strings.NewReader(body))
					req.Header.Set("X-API-KEY", env["E2B_SHIM_ADAPTER_API_KEY"])
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					return resp
				}
				resp := request("POST", "/v2/sandboxes", `{"templateID":"base"}`)
				var created struct{ SandboxID, EnvdAccessToken string }
				if resp.StatusCode != 201 {
					t.Fatalf("create=%d", resp.StatusCode)
				}
				json.NewDecoder(resp.Body).Decode(&created)
				resp.Body.Close()
				routed, _ := http.NewRequest("GET", "http://"+data+"/files", nil)
				routed.Header.Set("E2b-Sandbox-Id", created.SandboxID)
				routed.Header.Set("E2b-Sandbox-Port", "49983")
				routed.Header.Set("X-Access-Token", created.EnvdAccessToken)
				stream, err := client.Do(routed)
				if err != nil {
					t.Fatal(err)
				}
				defer stream.Body.Close()
				first := make([]byte, 6)
				if _, err := io.ReadFull(stream.Body, first); err != nil {
					t.Fatal(err)
				}
				streamErr := make(chan error, 1)
				go func() { _, err := io.Copy(io.Discard, stream.Body); streamErr <- err }()
				for _, status := range []int{204, 409} {
					resp = request("POST", "/sandboxes/"+created.SandboxID+"/pause", `{}`)
					resp.Body.Close()
					if resp.StatusCode != status {
						t.Fatalf("pause=%d want=%d", resp.StatusCode, status)
					}
				}
				select {
				case err := <-streamErr:
					if err == nil {
						t.Fatal("drained stream became successful")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("stream still active after 204")
				}
				select {
				case <-ended:
				case <-time.After(3 * time.Second):
					t.Fatal("upstream still active after drain")
				}
				resp, err = client.Do(routed)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 503 {
					t.Fatalf("new request admitted after pause: %d", resp.StatusCode)
				}
			}
			if posts.Load() != 1 || daemon.Stats().Init != 1 {
				t.Fatalf("native mutations=%d envd init=%d", posts.Load(), daemon.Stats().Init)
			}
		})
	}
}
