// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter_test

import (
	"encoding/json"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type autoListFixture struct {
	f     *autoInfoFixture
	lists atomic.Int64
	shift atomic.Int64
}

func newAutoListFixture(t *testing.T, modify ...func(adapter.Options) adapter.Options) *autoListFixture {
	t.Helper()
	f := newAutoInfoFixture(t)
	l := &autoListFixture{f: f}
	target, _ := url.Parse(f.h.cfg.NativeAPIURL)
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: target.Scheme, Host: target.Host})
	var mu sync.Mutex
	ids := []string{}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == target.Path+"/sandboxes" {
			l.lists.Add(1)
			mu.Lock()
			snapshot := append([]string(nil), ids...)
			mu.Unlock()
			items := []any{}
			for _, id := range snapshot {
				req, _ := http.NewRequest("GET", f.h.cfg.NativeAPIURL+"/sandboxes/"+id, nil)
				req.Header.Set("OPEN-SANDBOX-API-KEY", testNativeAPIKey)
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Error(err)
					w.WriteHeader(503)
					return
				}
				var item map[string]any
				err = json.NewDecoder(res.Body).Decode(&item)
				res.Body.Close()
				if err != nil {
					t.Error(err)
					w.WriteHeader(503)
					return
				}
				if res.StatusCode == 200 {
					items = append(items, item)
				}
			}
			pages := 0
			if len(items) > 0 {
				pages = 1
			}
			json.NewEncoder(w).Encode(map[string]any{"items": items, "pagination": map[string]any{"page": 1, "pageSize": 200, "totalItems": len(items), "totalPages": pages, "hasNextPage": false}})
			return
		}
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, r)
		if r.Method == "POST" && r.URL.Path == target.Path+"/sandboxes" && rec.Code == 202 {
			var created struct {
				ID string `json:"id"`
			}
			json.Unmarshal(rec.Body.Bytes(), &created)
			mu.Lock()
			ids = append(ids, created.ID)
			mu.Unlock()
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(backend.Close)
	cfg := *f.h.cfg
	cfg.NativeAPIURL = backend.URL + target.Path
	cfg.ListReadinessPath = filepath.Join(protectedListDir(t), "ready.json")
	now := time.Now().UTC()
	b, _ := json.Marshal(map[string]any{"schema": "e16-native-list-readiness-v1", "native_api_url": cfg.NativeAPIURL, "native_commit": "48b0ead2a0d2648ba22c877383e95a00c0b3648a", "adapter_id": cfg.AdapterID, "observed_at": now, "valid_until": now.Add(4 * time.Minute), "crd_ready": true})
	os.WriteFile(cfg.ListReadinessPath, b, 0600)
	c, err := native.NewClient(native.ClientConfig{BaseURL: cfg.NativeAPIURL, APIKey: cfg.NativeAPIKey, ReadMaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	opts := adapter.Options{Config: &cfg, Native: c, Initializer: f.h.init, Admission: f.h.admission, Clock: func() time.Time { return time.Now().Add(time.Duration(l.shift.Load()) * time.Second) }}
	for _, fn := range modify {
		opts = fn(opts)
	}
	h, err := adapter.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(h)
	t.Cleanup(f.server.Close)
	return l
}
func (l *autoListFixture) page(t *testing.T, q string) (int, string, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", l.f.server.URL+"/compat/e2b/v2/sandboxes?"+q, nil)
	req.Header.Set("X-API-KEY", testAdapterAPIKey)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("X-Next-Token"), b
}
func TestAutoCreateBoundedCursor(t *testing.T) {
	for _, mode := range []string{"stable", "changed", "failed-consumed-item", "filter", "order", "state", "limit", "tampered", "expired", "foreign-scope"} {
		t.Run(mode, func(t *testing.T) {
			l := newAutoListFixture(t)
			var ids []string
			for i := 0; i < 2; i++ {
				status, id, b := l.f.create(t)
				if status != 201 {
					t.Fatalf("%d %s", status, b)
				}
				ids = append(ids, id)
			}
			before := l.f.patchRequests.Load()
			status, token, b := l.page(t, "limit=1")
			if status != 200 || token == "" {
				t.Fatalf("%d %s", status, b)
			}
			var first []struct {
				ID string `json:"sandboxID"`
			}
			json.Unmarshal(b, &first)
			if len(first) != 1 {
				t.Fatal(string(b))
			}
			q := "limit=1&nextToken=" + url.QueryEscape(token)
			want := 200
			switch mode {
			case "changed":
				status, _, b := l.f.create(t)
				if status != 201 {
					t.Fatalf("%d %s", status, b)
				}
				want = 503
			case "failed-consumed-item":
				l.f.h.fakeNative.SetState(first[0].ID, native.StateFailed, "fixture", "")
				want = 503
			case "filter":
				q += "&metadata=team%3Duser"
				want = 400
			case "order":
				q += "&order=asc"
				want = 400
			case "state":
				q += "&state=running"
				want = 400
			case "limit":
				q = strings.Replace(q, "limit=1", "limit=2", 1)
				want = 400
			case "tampered":
				q = "limit=1&nextToken=x" + url.QueryEscape(token)
				want = 400
			case "expired":
				l.shift.Store(61)
				want = 400
			case "foreign-scope":
				other := newAutoListFixture(t)
				status, _, b = other.page(t, q)
				if status != 400 {
					t.Fatalf("%d %s", status, b)
				}
				return
			}
			listBefore := l.lists.Load()
			status, next, b := l.page(t, q)
			if status != want || next != "" {
				t.Fatalf("%s %d %s", mode, status, b)
			}
			if want == 400 && l.lists.Load() != listBefore {
				t.Fatal("invalid cursor reached backend")
			}
			if mode == "stable" {
				var second []struct {
					ID string `json:"sandboxID"`
				}
				json.Unmarshal(b, &second)
				if len(second) != 1 || second[0].ID == first[0].ID {
					t.Fatal("duplicate or partial traversal")
				}
				if l.f.patchRequests.Load() != before {
					t.Fatal("pagination mutated evidence")
				}
				if l.lists.Load() != 2 {
					t.Fatal("not one native enumeration per SDK page")
				}
			}
		})
	}
}
func TestNormalPinnedSDKAutoCreateTwoPages(t *testing.T) {
	python := os.Getenv("E16_PINNED_PYTHON")
	if python == "" {
		t.Skip("supply normal pinned SDK environment")
	}
	l := newAutoListFixture(t)
	cmd := exec.Command(python, "../../tests/list/cursor.py", l.f.server.URL+"/compat/e2b", testAdapterAPIKey)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, b)
	}
	t.Log(string(b))
	if l.f.patchRequests.Load() != 2 {
		t.Fatal("expected automatic evidence for exactly two ordinary creates")
	}
}
