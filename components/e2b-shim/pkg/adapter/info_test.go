// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"context"
	"encoding/json"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Synthetic attestations test boundaries; none claims to measure a VM.
func infoFacts() adapter.InfoFacts {
	return adapter.InfoFacts{Revision: "tpl-base.rev-1", NativeTemplateID: "native-tpl-base", TemplateUID: "fake-template-uid", TemplateGeneration: 7, ArtifactDigest: strings.Repeat("a", 64), CPUCount: 2, MemoryMiB: 768, DiskBytes: 9 * (1 << 30), EnvdVersion: "0.1.4", EnvdBinarySHA256: strings.Repeat("b", 64), CapacityReceiptSHA256: strings.Repeat("c", 64), BuildReceiptSHA256: strings.Repeat("d", 64)}
}
func infoProfile() adapter.InfoProfile {
	return adapter.InfoProfile{Schema: "e14-instance-info-v1", Revisions: []adapter.InfoFacts{infoFacts()}}
}

type infoFixture struct {
	h           *harness
	client      *native.Client
	verifier    *adapter.InfoVerifier
	sbx         *native.Sandbox
	evidence    adapter.InfoEvidence
	server      *httptest.Server
	probes      atomic.Int64
	probeStatus atomic.Int64
	onProbe     func()
}

func newInfoFixture(t *testing.T) *infoFixture {
	t.Helper()
	f := &infoFixture{h: newHarness(t, harnessOpts{})}
	f.probeStatus.Store(200)
	res, body := f.h.do(t, "POST", "/compat/e2b/v2/sandboxes", testAdapterAPIKey, `{"templateID":"base","metadata":{"team":"user"}}`)
	if res.StatusCode != 201 {
		t.Fatalf("create %d %s", res.StatusCode, body)
	}
	var created struct {
		ID string `json:"sandboxID"`
	}
	if json.Unmarshal(body, &created) != nil {
		t.Fatal("bad create")
	}
	var err error
	f.client, err = native.NewClient(native.ClientConfig{BaseURL: f.h.cfg.NativeAPIURL, APIKey: f.h.cfg.NativeAPIKey, ReadMaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	f.sbx, err = f.client.GetSandbox(context.Background(), created.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.verifier, err = adapter.NewInfoVerifier(f.h.cfg, infoProfile(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.evidence = adapter.InfoEvidence{SandboxID: created.ID, SandboxUID: "fake-instance-uid", CreatedAt: f.sbx.CreatedAt, ObservedAt: time.Now().UTC(), ReadyTransitionAt: *f.sbx.Status.LastTransitionAt, InitReceiptSHA256: strings.Repeat("e", 64), Facts: infoFacts()}
	f.seal(t, f.evidence)
	deriver, err := rules.NewTokenDeriver(f.h.cfg.HMACKey, f.h.cfg.HMACKeyVersion, f.h.cfg.AdapterID)
	if err != nil {
		t.Fatal(err)
	}
	token, err := deriver.Derive(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.probes.Add(1)
		if r.Method != "GET" || r.URL.Path != "/private/metrics" || r.URL.RawQuery != "route=one" || r.Header.Get("Native-Route") != "fixture" {
			t.Error("unexpected probe scope")
			w.WriteHeader(500)
			return
		}
		if f.onProbe != nil {
			f.onProbe()
		}
		if r.Header.Get("X-Access-Token") == token {
			w.WriteHeader(int(f.probeStatus.Load()))
		} else {
			w.WriteHeader(401)
		}
	}))
	t.Cleanup(guest.Close)
	f.h.fakeNative.SetEndpoint(created.ID, adapter.EnvdPort, native.Endpoint{URL: guest.URL + "/private?route=one", Headers: map[string]string{"Native-Route": "fixture", "X-Access-Token": "must-be-overridden"}})
	f.mount(t, f.h.cfg, f.verifier)
	return f
}
func (f *infoFixture) mount(t *testing.T, cfg *config.Config, v *adapter.InfoVerifier) {
	t.Helper()
	ah, err := adapter.New(adapter.Options{Config: cfg, Native: f.client, Initializer: f.h.init, Admission: f.h.admission, Info: v})
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(ah)
	t.Cleanup(f.server.Close)
}
func (f *infoFixture) seal(t *testing.T, e adapter.InfoEvidence) {
	t.Helper()
	patch, err := f.verifier.Seal(e)
	if err != nil {
		t.Fatal(err)
	}
	f.patch(t, patch)
}
func (f *infoFixture) patch(t *testing.T, p native.MetadataPatch) {
	t.Helper()
	if _, err := f.client.PatchMetadata(context.Background(), f.sbx.ID, p); err != nil {
		t.Fatal(err)
	}
}
func (f *infoFixture) get(t *testing.T, key string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", f.server.URL+"/compat/e2b/sandboxes/"+f.sbx.ID, nil)
	req.Header.Set("X-API-KEY", key)
	res, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, b
}
func TestInfoWireSignedReceiptAndOmission(t *testing.T) {
	f := newInfoFixture(t)
	before := f.h.fakeNative.Stats()
	status, body := f.get(t, testAdapterAPIKey)
	if status != 200 {
		t.Fatalf("info %d %s", status, body)
	}
	var data map[string]any
	if json.Unmarshal(body, &data) != nil {
		t.Fatal("bad JSON")
	}
	for _, k := range []string{"alias", "envdAccessToken", "network", "lifecycle", "pauseMode", "volumeMounts", "allowInternetAccess", "buildID", "domain"} {
		if _, ok := data[k]; ok {
			t.Errorf("unproved optional %s present", k)
		}
	}
	if data["memoryMB"] != float64(768) || data["cpuCount"] != float64(2) || data["diskSizeMB"] != float64(9216) || data["templateID"] != "tpl-base" || data["state"] != "running" || data["envdVersion"] != "0.1.4" {
		t.Fatalf("wrong facts: %s", body)
	}
	metadata := data["metadata"].(map[string]any)
	if len(metadata) != 1 || metadata["team"] != "user" {
		t.Fatal("reserved metadata leaked")
	}
	if f.probes.Load() != 2 {
		t.Fatal("missing auth/no-auth probes")
	}
	after := f.h.fakeNative.Stats()
	if after.Create != before.Create || after.Delete != before.Delete || after.PatchMetadata != before.PatchMetadata || len(f.h.init.Calls()) != 1 {
		t.Fatal("GET mutated")
	}
	if path := os.Getenv("E14_WIRE_CAPTURE"); path != "" {
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func TestInfoHistoricalRevisionSurvivesAliasAndDirectoryChange(t *testing.T) {
	f := newInfoFixture(t)
	cfg := *f.h.cfg
	cfg.Templates = append([]config.TemplateMapping(nil), cfg.Templates...)
	cfg.Templates[0].Aliases = nil
	no := false
	cfg.Templates[0].Ready = &no
	cfg.Templates = append(cfg.Templates, config.TemplateMapping{TemplateID: "new-base", Aliases: []string{"base"}, Revision: "new-revision", NativeTemplateID: "different-native", ExpectedEnvdVersion: "0.1.4", DefaultUser: "user"})
	f.mount(t, &cfg, f.verifier)
	status, body := f.get(t, testAdapterAPIKey)
	if status != 200 || !strings.Contains(string(body), `"templateID":"tpl-base"`) {
		t.Fatalf("%d %s", status, body)
	}
}
func TestInfoStateFailuresAndNoGuestWake(t *testing.T) {
	cases := []struct {
		state native.State
		want  int
	}{{native.StatePaused, 501}, {native.StatePausing, 409}, {native.StateResuming, 409}, {native.StatePending, 409}, {native.StateFailed, 503}, {native.StateUnknown, 503}, {native.StateStopping, 503}, {native.StateTerminated, 404}}
	for _, tt := range cases {
		t.Run(string(tt.state), func(t *testing.T) {
			f := newInfoFixture(t)
			if err := f.h.fakeNative.SetState(f.sbx.ID, tt.state, "", ""); err != nil {
				t.Fatal(err)
			}
			status, b := f.get(t, testAdapterAPIKey)
			if status != tt.want {
				t.Fatalf("%d %s", status, b)
			}
			if f.probes.Load() != 0 {
				t.Fatal("probed non-running guest")
			}
		})
	}
}
func TestInfoAttestationTamperAndCopy(t *testing.T) {
	cases := map[string]func(*infoFixture, *testing.T){
		"signature": func(f *infoFixture, t *testing.T) {
			s := "v" + strings.Repeat("A", 43) + "v"
			f.patch(t, native.MetadataPatch{"e2b-shim-info-sig": &s})
		},
		"chunk":     func(f *infoFixture, t *testing.T) { f.patch(t, native.MetadataPatch{"e2b-shim-info-0": nil}) },
		"copied-id": func(f *infoFixture, t *testing.T) { e := f.evidence; e.SandboxID = "other-id"; f.seal(t, e) },
		"created-at": func(f *infoFixture, t *testing.T) {
			e := f.evidence
			e.CreatedAt = e.CreatedAt.Add(-time.Second)
			f.seal(t, e)
		},
		"future": func(f *infoFixture, t *testing.T) {
			e := f.evidence
			e.ObservedAt = time.Now().Add(time.Hour)
			f.seal(t, e)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInfoFixture(t)
			mutate(f, t)
			status, b := f.get(t, testAdapterAPIKey)
			if status != 503 {
				t.Fatalf("%d %s", status, b)
			}
			if f.probes.Load() != 0 {
				t.Fatal("invalid evidence reached guest")
			}
		})
	}
}
func TestInfoScopeAndUnprovisionedFailures(t *testing.T) {
	for _, name := range []string{"no-receipt", "foreign", "bad-auth", "closed-admission", "reset-token"} {
		t.Run(name, func(t *testing.T) {
			f := newInfoFixture(t)
			want := 503
			key := testAdapterAPIKey
			switch name {
			case "no-receipt":
				f.patch(t, native.MetadataPatch{"e2b-shim-info-n": nil})
				want = 501
			case "foreign":
				s := "foreign"
				f.patch(t, native.MetadataPatch{rules.MetaKeyAdapterID: &s})
				want = 404
			case "bad-auth":
				key = "wrong"
				want = 401
			case "closed-admission":
				_ = f.h.admission.Close(context.Background(), f.sbx.ID)
				want = 409
			case "reset-token":
				f.probeStatus.Store(401)
			}
			status, b := f.get(t, key)
			if status != want {
				t.Fatalf("%d %s", status, b)
			}
		})
	}
}
func TestInfoReconcilesTerminationDuringProbe(t *testing.T) {
	f := newInfoFixture(t)
	f.onProbe = func() { _ = f.h.fakeNative.SetState(f.sbx.ID, native.StateTerminated, "", "") }
	status, b := f.get(t, testAdapterAPIKey)
	if status != 404 {
		t.Fatalf("%d %s", status, b)
	}
}
func TestInfoProfileValidationAndLoad(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	for name, change := range map[string]func(*adapter.InfoProfile){
		"unaligned-disk":   func(p *adapter.InfoProfile) { p.Revisions[0].DiskBytes = 4096 },
		"missing-binary":   func(p *adapter.InfoProfile) { p.Revisions[0].EnvdBinarySHA256 = "" },
		"missing-identity": func(p *adapter.InfoProfile) { p.Revisions[0].TemplateUID = "" },
		"mapping-mismatch": func(p *adapter.InfoProfile) { p.Revisions[0].NativeTemplateID = "new-template" },
		"duplicate":        func(p *adapter.InfoProfile) { p.Revisions = append(p.Revisions, p.Revisions[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			p := infoProfile()
			change(&p)
			if _, err := adapter.NewInfoVerifier(h.cfg, p, nil); err == nil {
				t.Fatal("accepted invalid profile")
			}
		})
	}
	if v, err := adapter.LoadInfoVerifier(h.cfg); v != nil || err != nil {
		t.Fatal("default enabled")
	}
	b, _ := json.Marshal(infoProfile())
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := *h.cfg
	cfg.InfoProfilePath = path
	if _, err := adapter.LoadInfoVerifier(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, []byte(` {}`)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.LoadInfoVerifier(&cfg); err == nil {
		t.Fatal("accepted trailing data")
	}
}

// The public native response omits identity/resources; test nil/expired fields
// at the existing Go client boundary without inventing a richer server schema.
type infoReadOverride struct {
	native.Lifecycle
	change func(*native.Sandbox)
}

func (n infoReadOverride) GetSandbox(ctx context.Context, id string) (*native.Sandbox, error) {
	s, err := n.Lifecycle.GetSandbox(ctx, id)
	if err == nil && s != nil {
		n.change(s)
	}
	return s, err
}
func TestInfoMissingAndExpiredNativeTimes(t *testing.T) {
	for name, change := range map[string]func(*native.Sandbox){
		"missing-expiry": func(s *native.Sandbox) { s.ExpiresAt = nil },
		"changed-ready-transition": func(s *native.Sandbox) {
			newer := s.Status.LastTransitionAt.Add(time.Second)
			s.Status.LastTransitionAt = &newer
		},
		"missing-ready-transition": func(s *native.Sandbox) { s.Status.LastTransitionAt = nil },
		"expired":                  func(s *native.Sandbox) { past := time.Now().Add(-time.Second); s.ExpiresAt = &past },
		"missing-created":          func(s *native.Sandbox) { s.CreatedAt = time.Time{} },
		"future-created":           func(s *native.Sandbox) { s.CreatedAt = time.Now().Add(time.Hour) },
		"id-mismatch":              func(s *native.Sandbox) { s.ID = "other-instance" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newInfoFixture(t)
			n := infoReadOverride{Lifecycle: f.client, change: change}
			ah, err := adapter.New(adapter.Options{Config: f.h.cfg, Native: n, Initializer: f.h.init, Admission: f.h.admission, Info: f.verifier})
			if err != nil {
				t.Fatal(err)
			}
			f.server = httptest.NewServer(ah)
			t.Cleanup(f.server.Close)
			status, b := f.get(t, testAdapterAPIKey)
			if status != 503 {
				t.Fatalf("%d %s", status, b)
			}
			if f.probes.Load() != 0 {
				t.Fatal("invalid native observation reached guest")
			}
		})
	}
}
func TestInfoEvidenceCannotCrossNativeScopeOrFactRevision(t *testing.T) {
	for _, changedScope := range []bool{false, true} {
		f := newInfoFixture(t)
		cfg := *f.h.cfg
		p := infoProfile()
		if changedScope {
			cfg.NativeAPIURL = "http://other-native.invalid/v1"
		} else {
			p.Revisions[0].MemoryMiB++
		}
		v, err := adapter.NewInfoVerifier(&cfg, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.mount(t, &cfg, v)
		status, b := f.get(t, testAdapterAPIKey)
		if status != 503 {
			t.Fatalf("%d %s", status, b)
		}
	}
}
func TestInfoUsesLatestNativeExpiryWithoutRenew(t *testing.T) {
	f := newInfoFixture(t)
	deadline := time.Now().UTC().Add(2 * time.Hour)
	n := infoReadOverride{Lifecycle: f.client, change: func(s *native.Sandbox) { s.ExpiresAt = &deadline }}
	ah, err := adapter.New(adapter.Options{Config: f.h.cfg, Native: n, Initializer: f.h.init, Admission: f.h.admission, Info: f.verifier})
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(ah)
	t.Cleanup(f.server.Close)
	status, b := f.get(t, testAdapterAPIKey)
	var result struct {
		EndAt time.Time `json:"endAt"`
	}
	if json.Unmarshal(b, &result) != nil || status != 200 || !result.EndAt.Equal(deadline) {
		t.Fatalf("%d %s", status, b)
	}
}
