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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/internal/fakeenvd"
	"github.com/alibaba/opensandbox/e2b-shim/internal/fakenative"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/service"
)

func TestRunServeOperationsAndActiveStreamShutdown(t *testing.T) {
	ended := make(chan struct{})
	fake := fakeenvd.New(fakeenvd.Config{DataHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/files" {
			w.WriteHeader(204)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
		close(ended)
	})})
	es := httptest.NewServer(fake)
	defer es.Close()
	env := serveEnv("127.0.0.1:0")
	fn := fakenative.New(fakenative.Config{APIKey: env["E2B_SHIM_NATIVE_API_KEY"], BasePath: "/v1", DefaultTemplates: []fakenative.TemplateSpec{{ID: "native-base", Ready: true, InitialState: native.StateRunning}}})
	fn.SetEndpoint("*", adapter.EnvdPort, native.Endpoint{URL: es.URL})
	ns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sandboxes/"+native.ReadinessProbeID {
			if r.Header.Get("OPEN-SANDBOX-API-KEY") != env["E2B_SHIM_NATIVE_API_KEY"] {
				t.Error("native probe key")
			}
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"code":"FSB::SANDBOX_NOT_FOUND"}`)
			return
		}
		fn.Handler().ServeHTTP(w, r)
	}))
	defer ns.Close()
	env["E2B_SHIM_NATIVE_API_URL"] = ns.URL + "/v1"
	env["E2B_SHIM_TEMPLATES"] = `[{"template_id":"base","native_template_id":"native-base","revision":"base.rev-1","default_user":"user","expected_envd_version":"0.8.0"}]`
	// The monitor receives a separate file reference, never a control-plane key.
	key := env["E2B_SHIM_OPERATIONS_API_KEY"]
	secretPath := filepath.Join(t.TempDir(), "operations-key")
	if err := os.WriteFile(secretPath, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	delete(env, "E2B_SHIM_OPERATIONS_API_KEY")
	env["E2B_SHIM_OPERATIONS_API_KEY_FILE"] = secretPath
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, logs syncBuffer
	done := make(chan int, 1)
	waited := false
	go func() {
		done <- run(ctx, []string{"serve", "--router-listen", "127.0.0.1:0", "--operations-listen", "127.0.0.1:0"}, &out, &logs, lookup(env))
	}()
	defer func() {
		cancel()
		if waited {
			return
		}
		select {
		case code := <-done:
			if code != exitOK {
				t.Errorf("serve shutdown=%d", code)
			}
		case <-time.After(12 * time.Second):
			t.Error("serve shutdown timeout")
		}
	}()
	control, data, private := waitForRoleListening(t, &logs, "adapter"), waitForRoleListening(t, &logs, "router"), waitForOperations(t, &logs)
	client := &http.Client{Timeout: 3 * time.Second}
	if status, _ := operationsHTTP(t, client, "GET", "http://"+private+"/readyz", key); status != 200 {
		t.Fatal("serve readiness")
	}
	r, _ := http.NewRequest("POST", "http://"+control+"/compat/e2b/v2/sandboxes", strings.NewReader(`{"templateID":"base"}`))
	r.Header.Set("X-API-KEY", env["E2B_SHIM_ADAPTER_API_KEY"])
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	var created struct{ SandboxID, EnvdAccessToken string }
	err = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 201 {
		t.Fatal("normal serve create failed")
	}
	route := func(path string) *http.Response {
		req, _ := http.NewRequest("POST", "http://"+data+path, nil)
		req.Header.Set("E2b-Sandbox-Id", created.SandboxID)
		req.Header.Set("E2b-Sandbox-Port", "49983")
		req.Header.Set("X-Access-Token", created.EnvdAccessToken)
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	for _, path := range []string{"/process.Process/CloseStdin", "/filesystem.Filesystem/Stat"} {
		res := route(path)
		res.Body.Close()
		if res.StatusCode != 204 {
			t.Fatal("normal RPC forwarding")
		}
	}
	status, _ := operationsHTTP(t, client, "POST", "http://"+control+"/compat/e2b/sandboxes/"+created.SandboxID+"/pause", env["E2B_SHIM_ADAPTER_API_KEY"])
	if status != 501 {
		t.Fatal("baseline unsupported contract changed")
	}
	_, metrics := operationsHTTP(t, client, "GET", "http://"+private+"/metrics", key)
	for _, want := range []string{
		`role="adapter",operation="create",result="success"} 1`,
		`role="adapter",operation="pause",result="unsupported"} 1`,
		`role="router",operation="command",result="success"} 1`,
		`role="router",operation="file",result="success"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("missing metric %s", want)
		}
	}
	if strings.Count(metrics, "# TYPE e2b_shim_candidate_pins_info gauge") != 1 || strings.Contains(metrics, `role="serve"`) || strings.Contains(metrics, "e2b_shim_profile_info") {
		t.Fatal("profile/role evidence boundary")
	}
	stream := route("/files")
	defer stream.Body.Close()
	first := make([]byte, 6)
	if _, err := io.ReadFull(stream.Body, first); err != nil {
		t.Fatal(err)
	}
	// Cancel the server, with the client independently alive: the real shared
	// router must drain its stream and all three listener lifetimes must end.
	cancel()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("server shutdown did not cancel active forwarding")
	}
	_, _ = io.Copy(io.Discard, stream.Body)
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("shutdown code=%d", code)
		}
		waited = true
	case <-time.After(3 * time.Second):
		t.Fatal("three-listener supervisor did not finish")
	}
	for _, addr := range []string{control, data, private} {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			t.Error("listener survived shutdown")
		}
	}
	if fn.Stats().Delete != 0 {
		t.Fatal("process shutdown mutated native resources")
	}
}

type operationDrainOwner struct {
	http.Handler
	calls atomic.Int32
}

func (d *operationDrainOwner) Shutdown(context.Context) error { d.calls.Add(1); return nil }
func TestOperationsSupervisorKeepsSingleDrainOwner(t *testing.T) {
	for _, failure := range []bool{false, true} {
		name := "cancel"
		if failure {
			name = "private_listener_failure"
		}
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Load(config.Source{LookupEnv: lookup(serveEnv("127.0.0.1:0"))})
			if err != nil {
				t.Fatal(err)
			}
			ops, err := service.NewOperations("serve", cfg, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			listen := func() net.Listener {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { ln.Close() })
				return ln
			}
			control, data, private := listen(), listen(), listen()
			owner := &operationDrainOwner{Handler: service.NewHandler()}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- serveWithOperations(ctx, private, ops, func(child context.Context) error {
					return service.ServeCoLocated(child, control, data, ops.Observe(service.NewHandler()), ops.ObserveRouter(owner), time.Second)
				})
			}()
			if failure {
				private.Close()
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if (err != nil) != failure {
					t.Fatalf("failure=%v err=%v", failure, err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown timeout")
			}
			if owner.calls.Load() != 1 {
				t.Fatalf("drain owner invoked %d times", owner.calls.Load())
			}
		})
	}
}
