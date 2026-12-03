// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package admissionipc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/router"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

type controller struct {
	*adapter.MemoryAdmissionController
	entered, release chan struct{}
	once             sync.Once
}

func (c *controller) Open(ctx context.Context, r adapter.AdmissionRecord) error {
	if c.entered != nil {
		c.once.Do(func() { close(c.entered) })
		<-c.release
	}
	return c.MemoryAdmissionController.Open(ctx, r)
}
func (c *controller) CloseAndDrain(ctx context.Context, id string) error { return c.Close(ctx, id) }

func tempInstance(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "u")
	if err != nil {
		t.Fatal(err)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
func start(t *testing.T, dir string, c Controller) (func(), *Client) {
	t.Helper()
	scope := strings.Repeat("a", 64)
	s, err := Listen(dir, scope, c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- s.Serve(ctx) }()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-result; err != nil {
			t.Error(err)
		}
		s.Close()
	})
	t.Cleanup(stop)
	client, err := NewClient(context.Background(), dir, scope)
	if err != nil {
		t.Fatal(err)
	}
	return stop, client
}
func record(id string) adapter.AdmissionRecord {
	return adapter.AdmissionRecord{SandboxID: id, TemplateRevision: "r1", EnvdVersion: "0.8.0", Initialized: true}
}

func TestPrivateIPCTransitionsAndAdapterReconnect(t *testing.T) {
	dir := tempInstance(t)
	owner := &controller{MemoryAdmissionController: adapter.NewMemoryAdmissionController()}
	_, c := start(t, dir, owner)
	for path, mode := range map[string]os.FileMode{dir: 0700, filepath.Join(dir, "admission.sock"): 0600, filepath.Join(dir, "router.lock"): 0600} {
		st, err := os.Lstat(path)
		if err != nil || st.Mode().Perm() != mode {
			t.Fatalf("private IPC permissions: %v", err)
		}
	}
	ctx := context.Background()
	if err := c.Open(ctx, record("sandbox-one")); err != nil {
		t.Fatal(err)
	}
	// A fresh adapter client queries the retained router state, not local memory.
	c2, err := NewClient(ctx, dir, c.scope)
	if err != nil {
		t.Fatal(err)
	}
	if open, err := c2.IsOpen(ctx, "sandbox-one"); !open || err != nil {
		t.Fatal(open, err)
	}
	if err := c2.CloseAndDrain(ctx, "sandbox-one"); err != nil {
		t.Fatal(err)
	}
	if err := c.Open(ctx, record("sandbox-one")); err == nil {
		t.Fatal("late Open crossed terminal Close")
	}
	if open, err := c2.IsOpen(ctx, "sandbox-one"); open || err != nil {
		t.Fatal(open, err)
	}
	if _, err := NewClient(ctx, dir, strings.Repeat("b", 64)); err == nil {
		t.Fatal("different deployment scope accepted")
	}
	if _, err := Listen(dir, c.scope, owner); err == nil {
		t.Fatal("second router acquired same instance")
	}
}

func TestPendingOpenCloseAndTimeoutAreFenced(t *testing.T) {
	for _, closeFirst := range []bool{false, true} {
		t.Run(map[bool]string{true: "close", false: "timeout"}[closeFirst], func(t *testing.T) {
			owner := &controller{MemoryAdmissionController: adapter.NewMemoryAdmissionController(), entered: make(chan struct{}), release: make(chan struct{})}
			_, c := start(t, tempInstance(t), owner)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- c.Open(ctx, record("sandbox-pending")) }()
			<-owner.entered
			if closeFirst {
				closeCtx, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
				if err := c.CloseAndDrain(closeCtx, "sandbox-pending"); err == nil {
					t.Fatal("unconfirmed pending Open reported drained")
				}
				stop()
			}
			if err := <-result; err == nil {
				t.Fatal("timed out Open confirmed")
			}
			close(owner.release)
			// Close waits for pending Open even when the peer has gone away.
			if err := c.CloseAndDrain(context.Background(), "sandbox-pending"); err != nil {
				t.Fatal(err)
			}
			if open, _ := owner.IsOpen(context.Background(), "sandbox-pending"); open {
				t.Fatal("late Open restored admission")
			}
			if err := c.Open(context.Background(), record("sandbox-pending")); err == nil {
				t.Fatal("closed ID reopened")
			}
		})
	}
}

func TestRouterBootPinsAndUnavailablePeer(t *testing.T) {
	dir := tempInstance(t)
	owner := &controller{MemoryAdmissionController: adapter.NewMemoryAdmissionController()}
	stop, old := start(t, dir, owner)
	stop()
	if _, err := old.IsOpen(context.Background(), "sandbox-one"); err == nil {
		t.Fatal("absent peer accepted")
	}
	_, current := start(t, dir, &controller{MemoryAdmissionController: adapter.NewMemoryAdmissionController()})
	if old.Open(context.Background(), record("sandbox-one")) == nil {
		t.Fatal("old boot command accepted")
	}
	if open, err := current.IsOpen(context.Background(), "sandbox-one"); open || err != nil {
		t.Fatal(open, err)
	}
}

func TestConcurrentIndependentIDs(t *testing.T) {
	_, c := start(t, tempInstance(t), &controller{MemoryAdmissionController: adapter.NewMemoryAdmissionController()})
	var wg sync.WaitGroup
	for _, id := range []string{"sandbox-a", "sandbox-b", "sandbox-c", "sandbox-d"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Open(context.Background(), record(id)); err != nil {
				t.Error(err)
			}
			if err := c.Close(context.Background(), id); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

type observationBackend struct {
	metadata map[string]string
	expires  time.Time
}

func (b observationBackend) GetSandbox(ctx context.Context, id string) (*native.Sandbox, error) {
	select {
	case <-time.After(10 * time.Millisecond):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &native.Sandbox{ID: id, Metadata: b.metadata, ExpiresAt: &b.expires, Status: native.SandboxStatus{State: native.StateRunning}}, nil
}
func (b observationBackend) GetEndpoint(context.Context, string, int) (*native.Endpoint, error) {
	return &native.Endpoint{URL: "http://127.0.0.1:49983"}, nil
}

func TestConcurrentRealHandlerMutations(t *testing.T) {
	env := map[string]string{
		"E2B_SHIM_NATIVE_API_URL": "http://127.0.0.1:1/v1", "E2B_SHIM_ADAPTER_ID": "test",
		"E2B_SHIM_HMAC_KEY_VERSION": "v1", "E2B_SHIM_TIMEOUT_MAX_SECONDS": "3600",
		"E2B_SHIM_ADAPTER_API_KEY": "synthetic-adapter", "E2B_SHIM_NATIVE_API_KEY": "synthetic-native",
		"E2B_SHIM_HMAC_KEY": "synthetic-hmac", "E2B_SHIM_TEMPLATES": `[{"template_id":"base","native_template_id":"base","revision":"r1","default_user":"user","expected_envd_version":"0.8.0"}]`,
	}
	cfg, err := config.Load(config.Source{LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := rules.EncodeSandboxMetadata(rules.MetadataEncodeInput{AdapterID: cfg.AdapterID, Revision: "r1", HMACKeyVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := router.New(router.Options{Config: cfg, Native: observationBackend{metadata: metadata, expires: time.Now().Add(time.Minute)}, RequireOpen: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
	_, c := start(t, tempInstance(t), h)
	var wg sync.WaitGroup
	for _, id := range []string{"sandbox-a", "sandbox-b", "sandbox-c", "sandbox-d"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Open(context.Background(), record(id)); err != nil {
				t.Error(err)
				return
			}
			if open, err := c.IsOpen(context.Background(), id); !open || err != nil {
				t.Error(open, err)
			}
			if err := c.CloseAndDrain(context.Background(), id); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
