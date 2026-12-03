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

package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/internal/fakenative"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/service"
)

func admissionRecord(f *fixture) adapter.AdmissionRecord {
	return adapter.AdmissionRecord{SandboxID: f.id, Initialized: true, TemplateRevision: "rev-1", EnvdVersion: "0.8.0"}
}

func managed(t *testing.T, f *fixture) {
	t.Helper()
	h, err := New(Options{Config: f.cfg, Native: f.client, RequireOpen: true, CacheTTL: f.h.ttl})
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	t.Cleanup(func() {
		if err := h.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
}

func TestManagedAdmissionAndRestart(t *testing.T) {
	f := setup(t, http.HandlerFunc(okHandler), 0)
	managed(t, f)
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 204)
	if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
		t.Fatal(err)
	}
	// Still Running natively: closing must survive a later cache refresh.
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
	if open, err := f.h.IsOpen(context.Background(), f.id); open || err != nil {
		t.Fatalf("closed admission: %t, %v", open, err)
	}
	if len(f.h.admissions) != 0 || len(f.h.cache) != 0 {
		t.Fatal("closed/drained managed records not reclaimed")
	}
	// Explicit reconciled reopen is allowed, but a fresh process never infers it.
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	managed(t, f)
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 204)
}

func TestOpenFreshObservationAndCloseRace(t *testing.T) {
	f := setup(t, http.HandlerFunc(okHandler), 0)
	managed(t, f)
	blocked := &blockedEndpoint{Backend: f.client, entered: make(chan struct{}), release: make(chan struct{})}
	f.h.native = blocked
	result := make(chan error, 1)
	go func() { result <- f.h.Open(context.Background(), admissionRecord(f)) }()
	await(t, blocked.entered)
	if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
		t.Fatal(err)
	}
	close(blocked.release)
	if err := <-result; err == nil {
		t.Fatal("Open racing Close restored admission")
	}
	f.h.native = f.client
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	if err := f.fn.SetState(f.id, native.StatePaused, "", ""); err != nil {
		t.Fatal(err)
	}
	// A positive cached route cannot authorize Open/IsOpen after native pause.
	if err := f.h.Open(context.Background(), admissionRecord(f)); err == nil {
		t.Fatal("Open accepted stale Running cache")
	}
	if open, _ := f.h.IsOpen(context.Background(), f.id); open {
		t.Fatal("IsOpen accepted stale Running cache")
	}
}

func TestCloseCancelsPendingLookup(t *testing.T) {
	f := setup(t, http.HandlerFunc(okHandler), 0)
	f.h.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	blocked := &blockedEndpoint{Backend: f.client, entered: make(chan struct{}), release: make(chan struct{})}
	f.h.native = blocked
	result := make(chan int, 1)
	go func() { result <- f.status(f.request("GET", "/files", nil)) }()
	await(t, blocked.entered)
	if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, <-result, 503)
	// No release was needed: cancellation ended native resolution without mu IO.
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
}

func TestCloseTimeoutRetainsDenialAndWaitsForConfirmation(t *testing.T) {
	f := setup(t, http.HandlerFunc(okHandler), 0)
	managed(t, f)
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	ctx, _, finish, ok := f.h.begin(context.Background(), f.id, httptest.NewRecorder())
	if !ok {
		t.Fatal("registration failed")
	}
	// Simulate an operation which has received cancellation but has not yet
	// confirmed forwarding exit. Close must not report success from cancel alone.
	budget, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if err := f.h.CloseAndDrain(budget, f.id); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close error = %v", err)
	}
	await(t, ctx.Done())
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
	if err := f.h.Open(context.Background(), admissionRecord(f)); err == nil {
		t.Fatal("reopened before in-flight operation confirmed exit")
	}
	finish()
	if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
		t.Fatal(err)
	}
	if len(f.h.admissions) != 0 {
		t.Fatal("drained record leaked")
	}
}

func await(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("operation did not complete within test budget")
	}
}

// liveStream uses ordinary response streaming and cancellation, never guest
// command execution or hostile request payloads. It covers HTTP/1 and h2c.
func liveStream(t *testing.T, h2 bool, configure ...func(*fixture)) (*fixture, <-chan struct{}, *atomic.Int32) {
	t.Helper()
	ended := make(chan struct{})
	hits := new(atomic.Int32)
	f := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ready\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
		close(ended)
	}), 30*time.Millisecond)
	managed(t, f)
	for _, config := range configure {
		config(f)
	}
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- service.ServeRouter(ctx, ln, f.h, time.Second) }()
	t.Cleanup(func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if h2 {
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetUnencryptedHTTP2(true)
	}
	t.Cleanup(transport.CloseIdleConnections)
	r := f.request("GET", "http://"+ln.Addr().String()+"/files", nil)
	r.RequestURI = ""
	requestCtx, stopRequest := context.WithCancel(context.Background())
	t.Cleanup(stopRequest)
	type response struct {
		resp *http.Response
		err  error
	}
	responses := make(chan response, 1)
	go func() {
		resp, err := (&http.Client{Transport: transport}).Do(r.WithContext(requestCtx))
		responses <- response{resp, err}
	}()
	var resp *http.Response
	select {
	case result := <-responses:
		if result.err != nil {
			t.Fatal(result.err)
		}
		resp = result.resp
	case <-time.After(3 * time.Second):
		t.Fatal("stream headers did not arrive")
	}
	t.Cleanup(func() { resp.Body.Close() })
	if h2 && resp.ProtoMajor != 2 || resp.StatusCode != 200 {
		t.Fatalf("stream response %s/%d", resp.Proto, resp.StatusCode)
	}
	first := make([]byte, len("ready\n"))
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan struct{})
	readResult := make(chan error, 1)
	f.streamResult = readResult
	go func() {
		_, err := io.Copy(io.Discard, resp.Body)
		readResult <- err
		close(readDone)
	}()
	t.Cleanup(func() { resp.Body.Close(); await(t, readDone) })
	return f, ended, hits
}

func TestCloseAndDrainActiveStreams(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "http1", true: "h2c"}[h2], func(t *testing.T) {
			f, ended, hits := liveStream(t, h2)
			if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
				t.Fatal(err)
			}
			await(t, ended)
			requireStreamInterrupted(t, f)
			requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
			if hits.Load() != 1 || len(f.h.admissions) != 0 || len(f.h.cache) != 0 {
				t.Fatal("forwarding replayed or managed resources leaked after drain")
			}
		})
	}
}

func TestActiveStreamNativeObservations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *fixture)
	}{
		{"delete", func(t *testing.T, f *fixture) {
			if err := f.client.DeleteSandbox(context.Background(), f.id); err != nil {
				t.Fatal(err)
			}
		}},
		{"pause", func(t *testing.T, f *fixture) {
			if err := f.fn.SetState(f.id, native.StatePaused, "", ""); err != nil {
				t.Fatal(err)
			}
		}},
		{"observer_failure", func(_ *testing.T, f *fixture) {
			f.fn.AddFault(fakenative.FaultRule{Operation: "get", StatusCode: 503})
		}},
		{"observer_timeout", func(_ *testing.T, f *fixture) {
			f.fn.AddFault(fakenative.FaultRule{Operation: "get", DelayMs: 2500})
		}},
		{"route_change", func(_ *testing.T, f *fixture) {
			f.fn.SetEndpoint(f.id, adapter.EnvdPort, native.Endpoint{URL: f.upstream + "/changed"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, ended, hits := liveStream(t, false)
			tc.change(t, f)
			await(t, ended)
			requireStreamInterrupted(t, f)
			// Drain additionally confirms the observer and local proxy have exited.
			if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
				t.Fatal(err)
			}
			if hits.Load() != 1 {
				t.Fatal("stream was replayed")
			}
		})
	}
}

func TestSharedAdapterDeleteWaitsForStreamsAndRetainsDenialOnConflict(t *testing.T) {
	f, ended, _ := liveStream(t, false)
	f.fn.AddFault(fakenative.FaultRule{Operation: "delete", StatusCode: 409, Remaining: 1})
	a, err := adapter.New(adapter.Options{Config: f.cfg, Native: f.client, Admission: f.h, Initializer: adapter.UnconfiguredEnvdInitializer{}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("DELETE", f.cfg.CompatPrefix+"/sandboxes/"+f.id, nil)
	r.Header.Set("X-API-KEY", f.cfg.AdapterAPIKey.Reveal())
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	requireStatus(t, w.Code, 409)
	await(t, ended)
	requireStreamInterrupted(t, f)
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	requireStatus(t, w.Code, 204)
	if f.fn.Stats().ActiveSandboxes != 0 {
		t.Fatal("fixture resource not released")
	}
}

func TestShutdownStopsStreamsAndFutureOpen(t *testing.T) {
	f, ended, _ := liveStream(t, true)
	if err := f.h.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	await(t, ended)
	requireStreamInterrupted(t, f)
	if err := f.h.Open(context.Background(), admissionRecord(f)); err == nil {
		t.Fatal("Open after shutdown")
	}
	requireStatus(t, f.status(f.request("GET", "/files", nil)), 503)
}

func TestActiveStreamExpiresAtAuthoritativeDeadline(t *testing.T) {
	f, ended, _ := liveStream(t, false, func(f *fixture) {
		deadline := time.Now().Add(300 * time.Millisecond)
		f.h.native = sandboxObservation{Backend: f.client, change: func(s *native.Sandbox) { s.ExpiresAt = &deadline }}
	})
	await(t, ended)
	requireStreamInterrupted(t, f)
	if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
		t.Fatal(err)
	}
}

func TestAdapterDoesNotDeleteBeforeDrainConfirmation(t *testing.T) {
	f := setup(t, http.HandlerFunc(okHandler), 0)
	managed(t, f)
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	_, _, finish, ok := f.h.begin(context.Background(), f.id, httptest.NewRecorder())
	if !ok {
		t.Fatal("registration failed")
	}
	defer finish()
	a, err := adapter.New(adapter.Options{Config: f.cfg, Native: f.client, Admission: f.h, Initializer: adapter.UnconfiguredEnvdInitializer{}})
	if err != nil {
		t.Fatal(err)
	}
	budget, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer stop()
	r := httptest.NewRequest("DELETE", f.cfg.CompatPrefix+"/sandboxes/"+f.id, nil).WithContext(budget)
	r.Header.Set("X-API-KEY", f.cfg.AdapterAPIKey.Reveal())
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	requireStatus(t, w.Code, 503)
	if w.Header().Get("Should-Retry") != "false" || f.fn.Stats().Delete != 0 {
		t.Fatal("unconfirmed drain allowed native delete or retry")
	}
}

// A deterministic slow downstream fixture: ordinary response writes block until
// the server's write deadline interrupts them. No large/hostile payload is used.
type slowWriter struct {
	header               http.Header
	entered, interrupted chan struct{}
	once                 sync.Once
}

func (w *slowWriter) Header() http.Header { return w.header }
func (w *slowWriter) WriteHeader(int)     {}
func (w *slowWriter) Write([]byte) (int, error) {
	close(w.entered)
	<-w.interrupted
	return 0, os.ErrDeadlineExceeded
}
func (w *slowWriter) SetReadDeadline(time.Time) error { return nil }
func (w *slowWriter) SetWriteDeadline(time.Time) error {
	w.once.Do(func() { close(w.interrupted) })
	return nil
}

func TestCloseAndDrainInterruptsDownstreamWrite(t *testing.T) {
	f := setup(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "normal reply") }), 0)
	f.h.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	w := &slowWriter{header: make(http.Header), entered: make(chan struct{}), interrupted: make(chan struct{})}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		f.h.ServeHTTP(w, f.request("GET", "/files", nil))
	}()
	await(t, w.entered)
	if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
		t.Fatal(err)
	}
	await(t, finished)
	await(t, w.interrupted)
}

func TestCloseAndDrainUpgrade(t *testing.T) {
	ended := make(chan struct{})
	f := setup(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(io.Discard, rw)
		close(ended)
	}), 0)
	managed(t, f)
	if err := f.h.Open(context.Background(), admissionRecord(f)); err != nil {
		t.Fatal(err)
	}
	rs := httptest.NewServer(f.h)
	defer rs.Close()
	r := f.request("GET", rs.URL+"/echo", nil)
	r.RequestURI = ""
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "echo")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	requireStatus(t, resp.StatusCode, 101)
	if err := f.h.CloseAndDrain(context.Background(), f.id); err != nil {
		t.Fatal(err)
	}
	await(t, ended)
}

// The client has no read timeout. Local cancellation must reach its socket as
// a reset/truncation error, never a successful EOF that could look like a result.
func requireStreamInterrupted(t *testing.T, f *fixture) {
	t.Helper()
	select {
	case err := <-f.streamResult:
		if err == nil {
			t.Fatal("canceled forwarding became a successful stream EOF")
		}
		t.Logf("client stream interrupted: %T: %v", err, err)
	case <-time.After(4 * time.Second):
		t.Fatal("client without read timeout remained blocked")
	}
}
