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

package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
)

func operationsConfig(t *testing.T) *config.Config {
	t.Helper()
	env := map[string]string{
		"E2B_SHIM_NATIVE_API_URL": "http://native.invalid/v1",
		"E2B_SHIM_ADAPTER_ID":     "test", "E2B_SHIM_HMAC_KEY_VERSION": "v1",
		"E2B_SHIM_TIMEOUT_MAX_SECONDS": "3600",
		"E2B_SHIM_OPERATIONS_API_KEY":  "fake-operations-key", "E2B_SHIM_ADAPTER_API_KEY": "fake-adapter-key", "E2B_SHIM_NATIVE_API_KEY": "fake-native-key",
		"E2B_SHIM_HMAC_KEY": "fake-hmac-key",
	}
	cfg, err := config.Load(config.Source{LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
func operationsRequest(method, path string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("X-API-KEY", "fake-operations-key")
	return r
}
func operationStatus(o *Operations, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	o.Handler().ServeHTTP(w, r)
	return w
}
func TestOperationsListenerAndProtectedConfig(t *testing.T) {
	for _, addr := range []string{"", "127.0.0.1:0", "[::1]:12345"} {
		if err := ValidateOperationsListen(addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{":8081", "0.0.0.0:8081", "[::]:8081", "localhost:8081", "192.0.2.1:8081", "127.0.0.1:65536", "127.0.0.1:01"} {
		if ValidateOperationsListen(addr) == nil {
			t.Errorf("accepted %s", addr)
		}
	}
	cfg := operationsConfig(t)
	for _, clear := range []func(*config.Config){
		func(c *config.Config) { c.HMACKey = config.Secret{} },
		func(c *config.Config) { c.AdapterAPIKey = config.Secret{} },
		func(c *config.Config) { c.NativeAPIKey = config.Secret{} },
		func(c *config.Config) { c.NativeAPIURL = "" },
		func(c *config.Config) { c.OperationsAPIKey = config.Secret{} },
		func(c *config.Config) { c.OperationsAPIKey = c.AdapterAPIKey },
	} {
		copy := *cfg
		clear(&copy)
		if _, err := NewOperations("adapter", &copy, func(context.Context) error { return nil }); err == nil {
			t.Error("missing protection accepted")
		}
	}
	// No mapping is valid for cleanup-only startup; readiness does not claim template readiness.
	if _, err := NewOperations("adapter", cfg, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
func TestOperationsAuthExactPathsAndMethods(t *testing.T) {
	var calls atomic.Int32
	o, _ := NewOperations("adapter", operationsConfig(t), func(context.Context) error { calls.Add(1); return nil })
	for _, path := range []string{"/readyz", "/metrics"} {
		for _, keys := range [][]string{nil, {"wrong"}, {"fake-operations-key", "fake-operations-key"}} {
			r := httptest.NewRequest("GET", path, nil)
			r.Header["X-Api-Key"] = keys
			if w := operationStatus(o, r); w.Code != 401 {
				t.Fatalf("auth status=%d", w.Code)
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unauthorized readiness reached native")
	}
	for _, path := range []string{"/readyz/", "//readyz", "/./readyz", "/metrics/", "/healthz", "/compat/e2b/v2/sandboxes"} {
		if w := operationStatus(o, operationsRequest("GET", path)); w.Code != 404 || w.Header().Get("Location") != "" {
			t.Fatalf("alias %s status=%d", path, w.Code)
		}
	}
	if w := operationStatus(o, operationsRequest("POST", "/readyz")); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatal("method guard")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid operations request reached native")
	}
	if w := operationStatus(o, operationsRequest("GET", "/readyz")); w.Code != 200 || w.Body.String() != "ready\n" {
		t.Fatal("ready check")
	}
	s := httptest.NewServer(o.Handler())
	defer s.Close()
	r, _ := http.NewRequest("HEAD", s.URL+"/readyz", nil)
	r.Header.Set("X-API-KEY", "fake-operations-key")
	resp, err := s.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || len(b) != 0 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("HEAD contract")
	}
}
func TestReadinessCoalescingFailureRecoveryAndDrain(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	o, _ := NewOperations("router", operationsConfig(t), func(ctx context.Context) error {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if fail.Load() {
			return errors.New("sensitive backend reason")
		}
		return nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := operationStatus(o, operationsRequest("GET", "/readyz")); w.Code != 200 {
				t.Errorf("concurrent status %d", w.Code)
			}
		}()
	}
	<-started
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
	expire := func() { o.mu.Lock(); o.checked = time.Now().Add(-2 * time.Second); o.mu.Unlock() }
	fail.Store(true)
	expire()
	if w := operationStatus(o, operationsRequest("GET", "/readyz")); w.Code != 503 || w.Body.String() != "not ready: backend_unavailable\n" {
		t.Fatal("failure not closed/value-free")
	}
	fail.Store(false)
	expire()
	if w := operationStatus(o, operationsRequest("GET", "/readyz")); w.Code != 200 {
		t.Fatal("did not recover")
	}
	o.Stop()
	if w := operationStatus(o, operationsRequest("GET", "/readyz")); w.Code != 503 {
		t.Fatal("ready during drain")
	}
	if !strings.Contains(operationStatus(o, operationsRequest("GET", "/metrics")).Body.String(), `e2b_shim_ready{role="router"} 0`) {
		t.Fatal("drain gauge")
	}
}
func TestMetricsFixedSeriesAndNoRequestValues(t *testing.T) {
	o, _ := NewOperations("adapter", operationsConfig(t), func(context.Context) error { return nil })
	statuses := []int{201, 401, 400, 503, 501, 302}
	for i, status := range statuses {
		h := o.Observe(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		h.ServeHTTP(httptest.NewRecorder(), operationsRequest("POST", fmt.Sprintf("/compat/e2b/v2/sandboxes?id=secret-id-%d", i)))
	}
	h := o.Observe(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	for i := 0; i < 1000; i++ {
		r := httptest.NewRequest("GET", fmt.Sprintf("/private-file-%d?command=secret-command&token=secret-token", i), strings.NewReader("secret-content"))
		r.Header.Set("X-API-KEY", "secret-key")
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	// Canceled requests and panics have finite categories, without logging values.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.ServeHTTP(httptest.NewRecorder(), operationsRequest("GET", "/compat/e2b/sandboxes/secret-id").WithContext(ctx))
	func() {
		defer func() { _ = recover() }()
		o.Observe(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret-panic") })).ServeHTTP(httptest.NewRecorder(), operationsRequest("DELETE", "/compat/e2b/sandboxes/secret-id"))
	}()
	body := operationStatus(o, operationsRequest("GET", "/metrics")).Body.String()
	for _, secret := range []string{"secret-", "private-file-", "fake-", "native.invalid"} {
		if strings.Contains(body, secret) {
			t.Fatalf("metric leaked %s", secret)
		}
	}
	for _, result := range results {
		if !strings.Contains(body, `result="`+result+`"`) {
			t.Errorf("missing result %s", result)
		}
	}
	if !strings.Contains(body, `operation="unknown",result="rejected"} 1000`) || !strings.Contains(body, `le="+Inf"`) {
		t.Fatal("counter/histogram budget")
	}
	if len(strings.Split(body, "\n")) > 130 {
		t.Fatal("arbitrary requests created series")
	}
}
func TestObserverPreservesStreamingAndTrailers(t *testing.T) {
	o, _ := NewOperations("router", operationsConfig(t), func(context.Context) error { return nil })
	release := make(chan struct{})
	h := o.Observe(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Final")
		_, _ = w.Write([]byte("first\n"))
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		<-release
		_, _ = w.Write([]byte("second\x00\xff"))
		w.Header().Set("X-Final", "complete")
	}))
	s := httptest.NewServer(h)
	defer s.Close()
	defer close(release)
	c := &http.Client{Timeout: time.Second}
	resp, err := c.Get(s.URL + "/files?path=secret-file")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 6)
	if _, err = io.ReadFull(resp.Body, first); err != nil || string(first) != "first\n" {
		t.Fatal("first chunk buffered")
	}
	// A separate channel close is needed before reading the rest.
	release <- struct{}{}
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "second\x00\xff" || resp.Trailer.Get("X-Final") != "complete" {
		t.Fatal("stream or trailer changed")
	}
}

// A metrics wrapper must neither hide safe admission drain nor fabricate it.
type testDrainer struct{ calls int }

func (d *testDrainer) ServeHTTP(http.ResponseWriter, *http.Request) {}
func (d *testDrainer) Shutdown(context.Context) error {
	d.calls++
	return errors.New("expected drain result")
}
func TestObserverPreservesExistingDrainCapability(t *testing.T) {
	o, _ := NewOperations("router", operationsConfig(t), func(context.Context) error { return nil })
	raw := &testDrainer{}
	wrapped := o.Observe(raw)
	d, ok := wrapped.(interface{ Shutdown(context.Context) error })
	if !ok || d.Shutdown(context.Background()).Error() != "expected drain result" || raw.calls != 1 || !o.stopped.Load() {
		t.Fatal("existing drain capability lost")
	}
	if _, ok := o.Observe(http.NotFoundHandler()).(interface{ Shutdown(context.Context) error }); ok {
		t.Fatal("fabricated drain capability")
	}
}
