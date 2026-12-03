// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/internal/fakeenvd"
	"github.com/alibaba/opensandbox/e2b-shim/internal/fakenative"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

// The child runs the actual CLI/handlers in its own address space. All backend
// state and synthetic credentials belong to disposable loopback fixtures.
func TestSplitProcess(t *testing.T) {
	role := os.Getenv("E2B_SPLIT_TEST_ROLE")
	if role == "" {
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, []string{role, "--admission-dir", os.Getenv("E2B_SPLIT_TEST_DIR")}, os.Stdout, os.Stderr, os.LookupEnv))
}

type splitProcess struct {
	cmd     *exec.Cmd
	wait    chan error
	addr    string
	stopped bool
}

func startSplit(t *testing.T, role, dir string, env map[string]string) *splitProcess {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSplitProcess$")
	cmd.Env = []string{"E2B_SPLIT_TEST_ROLE=" + role, "E2B_SPLIT_TEST_DIR=" + dir, "GORACE=atexit_sleep_ms=0"}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	logs := new(syncBuffer)
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &splitProcess{cmd: cmd, wait: make(chan error, 1)}
	go func() { p.wait <- cmd.Wait() }()
	t.Cleanup(func() { p.stop(t, false) })
	p.addr = waitForRoleListening(t, logs, role)
	if p.addr == "" {
		t.Fatalf("%s did not start: %s", role, logs.String())
	}
	return p
}
func (p *splitProcess) stop(t *testing.T, abrupt bool) {
	t.Helper()
	if p.stopped {
		return
	}
	p.stopped = true
	if abrupt {
		_ = p.cmd.Process.Kill()
	} else {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case err := <-p.wait:
		if err != nil && !abrupt {
			t.Errorf("split process shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		_ = p.cmd.Process.Kill()
		t.Fatal("split process did not stop")
	}
}

func TestSplitProcessRestartAndDrain(t *testing.T) {
	dir, err := os.MkdirTemp("", "u")
	if err != nil {
		t.Fatal(err)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ended := make(chan struct{}, 4)
	data := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/files" {
			w.WriteHeader(204)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
		ended <- struct{}{}
	})
	fake := fakeenvd.New(fakeenvd.Config{DataHandler: data})
	es := httptest.NewServer(fake)
	defer es.Close()
	env := serveEnv("127.0.0.1:0")
	fn := fakenative.New(fakenative.Config{APIKey: env["E2B_SHIM_NATIVE_API_KEY"], BasePath: "/v1",
		DefaultTemplates: []fakenative.TemplateSpec{{ID: "native-base", Ready: true, InitialState: native.StateRunning}}})
	fn.SetEndpoint("*", adapter.EnvdPort, native.Endpoint{URL: es.URL})
	ns := httptest.NewServer(fn.Handler())
	defer ns.Close()
	env["E2B_SHIM_NATIVE_API_URL"] = ns.URL + "/v1"
	env["E2B_SHIM_TEMPLATES"] = `[{"template_id":"base","native_template_id":"native-base","revision":"base.rev-1","default_user":"user","expected_envd_version":"0.8.0"}]`
	router := startSplit(t, "router", dir, env)
	lifecycle := startSplit(t, "adapter", dir, env)
	client := &http.Client{Timeout: 3 * time.Second}
	control := func(method, path, body string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest(method, "http://"+lifecycle.addr+"/compat/e2b/"+path, strings.NewReader(body))
		r.Header.Set("X-API-KEY", env["E2B_SHIM_ADAPTER_API_KEY"])
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := control("POST", "v2/sandboxes", `{"templateID":"base"}`)
	var created struct{ SandboxID, EnvdAccessToken string }
	if resp.StatusCode != 201 {
		t.Fatalf("create status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	request := func(path string) *http.Request {
		r, _ := http.NewRequest("GET", "http://"+router.addr+path, nil)
		r.Header.Set("E2b-Sandbox-Id", created.SandboxID)
		r.Header.Set("E2b-Sandbox-Port", "49983")
		r.Header.Set("X-Access-Token", created.EnvdAccessToken)
		return r
	}
	status := func(want int) {
		t.Helper()
		resp, err := client.Do(request("/files"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("data status %d, want %d", resp.StatusCode, want)
		}
	}
	stream, err := (&http.Client{}).Do(request("/stream")) // no client read timeout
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
	// Abrupt adapter exit must not interrupt or forget router-owned admission.
	lifecycle.stop(t, true)
	status(204)
	select {
	case <-streamErr:
		t.Fatal("adapter exit interrupted retained stream")
	default:
	}
	lifecycle = startSplit(t, "adapter", dir, env)
	status(204)
	if fake.Stats().Init != 1 || fn.Stats().Create != 1 {
		t.Fatal("restart replayed initialization/allocation")
	}
	// The new adapter must drain a stream started by the previous process.
	fn.AddFault(fakenative.FaultRule{Operation: "delete", StatusCode: 409, Remaining: 1})
	resp = control("DELETE", "sandboxes/"+created.SandboxID, "")
	resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatalf("delete conflict %d", resp.StatusCode)
	}
	select {
	case err := <-streamErr:
		if err == nil {
			t.Fatal("drain became successful EOF")
		}
		t.Logf("client interruption: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("stream not drained")
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream not canceled")
	}
	status(503) // native remains Running after conflict
	lifecycle.stop(t, false)
	lifecycle = startSplit(t, "adapter", dir, env)
	status(503) // closure also survives adapter restart
	// A router crash loses both open/closed memory, but the new owner defaults
	// closed, and the old adapter's pinned boot may not mutate the new owner.
	router.stop(t, true)
	router = startSplit(t, "router", dir, env)
	status(503)
	deletes := fn.Stats().Delete
	resp = control("DELETE", "sandboxes/"+created.SandboxID, "")
	resp.Body.Close()
	if resp.StatusCode != 503 || fn.Stats().Delete != deletes {
		t.Fatal("old adapter boot allowed native DELETE")
	}
	lifecycle.stop(t, false)
	lifecycle = startSplit(t, "adapter", dir, env)
	status(503) // whole-profile restart is explicitly not recovery
	resp = control("DELETE", "sandboxes/"+created.SandboxID, "")
	resp.Body.Close()
	if resp.StatusCode != 204 || fn.Stats().ActiveSandboxes != 0 {
		t.Fatal("fresh adapter could not safely delete closed native fixture")
	}
	if fake.Stats().Init != 1 || fn.Stats().Create != 1 {
		t.Fatal("restart performed hidden recovery")
	}
	lifecycle.stop(t, false)
	router.stop(t, false)
}
