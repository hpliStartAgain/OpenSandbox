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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func waitForOperations(t *testing.T, logs *syncBuffer) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, `msg="operations listening"`) {
				for _, field := range strings.Fields(line) {
					if addr, ok := strings.CutPrefix(field, "addr="); ok {
						return addr
					}
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no private operations listener")
	return ""
}

func operationsHTTP(t *testing.T, client *http.Client, method, url string, keys ...string) (int, string) {
	t.Helper()
	r, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		r.Header.Add("X-API-KEY", key)
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// The normal CLI starts both real HTTP listeners. Only the native API is a
// synthetic loopback fixture; no injected management handler replaces wiring.
func TestRunPrivateOperationsBothRoles(t *testing.T) {
	for _, role := range []string{"adapter", "router"} {
		t.Run(role, func(t *testing.T) {
			env := serveEnv("127.0.0.1:0")
			var nativeCalls atomic.Int32
			var nativeStatus atomic.Int32
			nativeStatus.Store(404)
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nativeCalls.Add(1)
				if r.Method != "GET" || r.URL.Path != "/v1/sandboxes/"+native.ReadinessProbeID || r.URL.RawQuery != "" || r.Header.Get("OPEN-SANDBOX-API-KEY") != env["E2B_SHIM_NATIVE_API_KEY"] {
					t.Error("unexpected native request")
				}
				w.WriteHeader(int(nativeStatus.Load()))
				_, _ = io.WriteString(w, `{"code":"FSB::SANDBOX_NOT_FOUND","message":"secret-native-reason"}`)
			}))
			defer backend.Close()
			env["E2B_SHIM_NATIVE_API_URL"] = backend.URL + "/v1"
			ctx, cancel := context.WithCancel(context.Background())
			var out, logs syncBuffer
			codes := make(chan int, 1)
			go func() {
				codes <- run(ctx, []string{role, "--operations-listen", "127.0.0.1:0"}, &out, &logs, lookup(env))
			}()
			defer func() {
				cancel()
				select {
				case code := <-codes:
					if code != exitOK {
						t.Errorf("exit=%d", code)
					}
				case <-time.After(15 * time.Second):
					t.Error("shutdown timed out")
				}
			}()
			user, private := "http://"+waitForListening(t, &logs), "http://"+waitForOperations(t, &logs)
			client := &http.Client{Timeout: 3 * time.Second}
			key := env["E2B_SHIM_OPERATIONS_API_KEY"]
			for _, path := range []string{"/readyz", "/metrics"} {
				status, body := operationsHTTP(t, client, "GET", user+path, key)
				if status != 404 || strings.Contains(body, "e2b_shim_") {
					t.Fatalf("operations leaked to user listener: %d", status)
				}
				for _, keys := range [][]string{nil, {"wrong"}, {key, key}} {
					status, _ = operationsHTTP(t, client, "GET", private+path, keys...)
					if status != 401 {
						t.Fatalf("private auth status=%d", status)
					}
				}
			}
			if nativeCalls.Load() != 0 {
				t.Fatal("unauthorized probe reached native")
			}
			status, body := operationsHTTP(t, client, "HEAD", private+"/readyz", key)
			if status != 200 || body != "" {
				t.Fatal("HEAD readiness contract")
			}
			var wg sync.WaitGroup
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					status, _ := operationsHTTP(t, client, "GET", private+"/readyz", key)
					if status != 200 {
						t.Errorf("probe %d", status)
					}
				}()
			}
			wg.Wait()
			if nativeCalls.Load() != 1 {
				t.Fatalf("probe fanout %d", nativeCalls.Load())
			}
			status, body = operationsHTTP(t, client, "GET", private+"/metrics", key)
			if status != 200 || !strings.Contains(body, `e2b_shim_ready{role="`+role+`"} 1`) || !strings.Contains(body, `operation="`+map[string]string{"adapter": "unknown", "router": "envd_other"}[role]+`",result="rejected"} 2`) {
				t.Fatal("normal-entry metrics missing")
			}
			nativeStatus.Store(401)
			time.Sleep(1100 * time.Millisecond) // expire the documented one-second probe cache
			status, body = operationsHTTP(t, client, "GET", private+"/readyz", key)
			if status != 503 || body != "not ready: auth\n" {
				t.Fatal("native authentication failure was ready")
			}
			status, _ = operationsHTTP(t, client, "GET", user+"/healthz")
			if status != 200 {
				t.Fatal("native outage changed liveness")
			}
			nativeStatus.Store(404)
			time.Sleep(1100 * time.Millisecond)
			status, _ = operationsHTTP(t, client, "GET", private+"/readyz", key)
			if status != 200 {
				t.Fatal("native recovery not observed")
			}
			_, body = operationsHTTP(t, client, "GET", private+"/metrics", key)
			if strings.Contains(body, "secret-") || strings.Contains(body, "fake-") || strings.Contains(body, native.ReadinessProbeID) || strings.Contains(logs.String(), "secret-") {
				t.Fatal("sensitive value in telemetry")
			}
		})
	}
}

func TestRunOperationsRejectsPublicBindingBeforeConfig(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:9001", ":9001", "localhost:9001"} {
		var out, logs syncBuffer
		code := run(context.Background(), []string{"adapter", "--operations-listen", addr}, &out, &logs, func(string) (string, bool) {
			t.Error("configuration read before private-listener validation")
			return "", false
		})
		if code != exitError || strings.Contains(logs.String(), addr) || strings.Contains(logs.String(), "msg=listening") {
			t.Fatal("unsafe operations listen")
		}
	}
}

func TestRunOperationsBindFailureClosesUserListener(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := first.Addr().String()
	first.Close()
	var out, logs syncBuffer
	code := run(context.Background(), []string{"adapter", "--operations-listen", occupied.Addr().String()}, &out, &logs, lookup(serveEnv(addr)))
	if code != exitError || strings.Contains(logs.String(), "msg=listening") {
		t.Fatal("operations bind failure ignored")
	}
	rebound, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal("user listener orphaned")
	}
	rebound.Close()
}
