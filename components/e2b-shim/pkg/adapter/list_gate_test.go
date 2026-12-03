// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

// Direct ServeHTTP + an in-memory Lifecycle: no sockets, envd or load traffic.
type gateNative struct {
	native.Lifecycle
	calls, other, outcome atomic.Int64
	entered               chan struct{}
	release               <-chan struct{}
}

func (n *gateNative) ListSandboxes(ctx context.Context, r native.ListSandboxesRequest) (*native.ListSandboxesResult, error) {
	n.calls.Add(1)
	if n.entered != nil {
		select {
		case n.entered <- struct{}{}:
		default:
		}
	}
	if n.release != nil {
		select {
		case <-n.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch n.outcome.Load() {
	case 1:
		return nil, errors.New("fixture backend unavailable")
	case 2:
		panic("fixture panic")
	}
	return &native.ListSandboxesResult{Items: []native.Sandbox{}, Pagination: native.PaginationInfo{Page: 1, PageSize: 200}}, nil
}
func (n *gateNative) GetSandbox(context.Context, string) (*native.Sandbox, error) {
	n.other.Add(1)
	return nil, errors.New("unexpected GET")
}
func (n *gateNative) GetEndpoint(context.Context, string, int) (*native.Endpoint, error) {
	n.other.Add(1)
	return nil, errors.New("unexpected endpoint")
}

type gateFixture struct {
	h       *adapter.Handler
	n       *gateNative
	path    string
	receipt []byte
}

func newGateFixture(t *testing.T, n *gateNative, enabled bool) *gateFixture {
	t.Helper()
	env := map[string]string{
		"E2B_SHIM_NATIVE_API_URL": "http://127.0.0.1:1/v1", "E2B_SHIM_ADAPTER_ID": "list-gate-fixture", "E2B_SHIM_HMAC_KEY_VERSION": "v1",
		"E2B_SHIM_TIMEOUT_MAX_SECONDS": "3600", "E2B_SHIM_ADAPTER_API_KEY": "gate-api", "E2B_SHIM_NATIVE_API_KEY": "gate-native",
		"E2B_SHIM_HMAC_KEY": "gate-token-root", "E2B_SHIM_INFO_EVIDENCE_KEY": strings.Repeat("e", 40), "E2B_SHIM_INFO_EVIDENCE_KEY_VERSION": "ev1",
		"E2B_SHIM_TEMPLATES": `[{"template_id":"tpl-base","native_template_id":"native-tpl-base","revision":"tpl-base.rev-1","default_user":"user","expected_envd_version":"0.1.4"}]`,
	}
	cfg, err := config.Load(config.Source{LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
	if err != nil {
		t.Fatal(err)
	}
	v, err := adapter.NewInfoVerifier(cfg, infoProfile(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &gateFixture{n: n, path: filepath.Join(protectedListDir(t), "ready.json")}
	now := time.Now().UTC()
	f.receipt, _ = json.Marshal(map[string]any{"schema": "e16-native-list-readiness-v1", "native_api_url": cfg.NativeAPIURL, "native_commit": "48b0ead2a0d2648ba22c877383e95a00c0b3648a", "adapter_id": cfg.AdapterID, "observed_at": now, "valid_until": now.Add(time.Minute), "crd_ready": true})
	if err := os.WriteFile(f.path, f.receipt, 0600); err != nil {
		t.Fatal(err)
	}
	if enabled {
		cfg.ListReadinessPath = f.path
	}
	f.h, err = adapter.New(adapter.Options{Config: cfg, Native: n, Info: v, Initializer: adapter.UnconfiguredEnvdInitializer{}, Admission: adapter.NewMemoryAdmissionController()})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *gateFixture) call(ctx context.Context, q, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://fixture/compat/e2b/v2/sandboxes"+q, nil).WithContext(ctx)
	r.Header.Set("X-API-KEY", key)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}
func TestListSingleInflightNormalEntryWithoutNetwork(t *testing.T) {
	release := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	n := &gateNative{entered: make(chan struct{}, 1), release: release}
	f := newGateFixture(t, n, true)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.call(context.Background(), "", "gate-api") }()
	select {
	case <-n.entered:
	case <-time.After(time.Second):
		t.Fatal("first list not entered")
	}
	// Exactly one ordinary contender, not an attack or throughput test.
	w := f.call(context.Background(), "", "gate-api")
	if w.Code != 503 || !strings.Contains(w.Body.String(), "list_busy") || n.calls.Load() != 1 || n.other.Load() != 0 {
		t.Fatalf("contender status=%d native=%d other=%d", w.Code, n.calls.Load(), n.other.Load())
	}
	independent := newGateFixture(t, &gateNative{}, true)
	if independent.call(context.Background(), "", "gate-api").Code != 200 {
		t.Fatal("gate became process-global")
	}
	close(release)
	released = true
	select {
	case w = <-done:
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("first list did not release")
	}
	if f.call(context.Background(), "", "gate-api").Code != 200 || n.calls.Load() != 2 {
		t.Fatal("gate was not released")
	}
}
func TestListInflightReleaseOnEveryExit(t *testing.T) {
	for _, mode := range []string{"success", "query", "cursor", "readiness", "backend", "canceled", "panic", "unauthenticated"} {
		t.Run(mode, func(t *testing.T) {
			n := &gateNative{}
			f := newGateFixture(t, n, true)
			q, key := "", "gate-api"
			ctx := context.Background()
			want := 200
			switch mode {
			case "query":
				q = "?limit=0"
				want = 400
			case "cursor":
				q = "?nextToken=not-a-cursor"
				want = 400
			case "readiness":
				os.Remove(f.path)
				want = 503
			case "backend":
				n.outcome.Store(1)
				want = 503
			case "canceled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
				want = 503
			case "panic":
				n.outcome.Store(2)
			case "unauthenticated":
				key = "wrong-fixture-key"
				want = 401
			}
			if mode == "panic" {
				panicked := false
				func() { defer func() { panicked = recover() != nil }(); f.call(ctx, q, key) }()
				if !panicked {
					t.Fatal("fixture panic missing")
				}
			} else if w := f.call(ctx, q, key); w.Code != want {
				t.Fatalf("first=%d want=%d", w.Code, want)
			}
			n.outcome.Store(0)
			os.WriteFile(f.path, f.receipt, 0600)
			if w := f.call(context.Background(), "", "gate-api"); w.Code != 200 {
				t.Fatalf("gate stuck after %s: %d", mode, w.Code)
			}
			if n.other.Load() != 0 {
				t.Fatal("unexpected envd/native projection")
			}
		})
	}
}
func TestListDefaultDisabledDoesNotProbe(t *testing.T) {
	n := &gateNative{}
	f := newGateFixture(t, n, false)
	if f.call(context.Background(), "", "gate-api").Code != 501 || f.call(context.Background(), "", "gate-api").Code != 501 || n.calls.Load() != 0 || n.other.Load() != 0 {
		t.Fatal("disabled list changed")
	}
}
