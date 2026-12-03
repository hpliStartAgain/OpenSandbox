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

package native_test

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const observed = `{"protocol":"e2b-lifecycle-v1","sandboxId":"sbx-one","namespace":"scope","uid":"uid-one","generation":7,"expiresAt":"2099-01-01T00:00:00Z","state":"Running","desiredState":"Running","deleting":false,"released":false,"checkpointIdentity":null,"ownership":{}}`
const submitted = `{"protocol":"e2b-lifecycle-v1","sandboxId":"sbx-one","namespace":"scope","uid":"uid-one","preGeneration":7,"generation":8}`

var fence = native.PauseFence{Namespace: "scope", UID: "uid-one", Generation: 7}

func TestPrototypeAuthenticatedRESTWire(t *testing.T) {
	var reads, writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("OPEN-SANDBOX-API-KEY") != fakeNativeAPIKey {
			t.Error("missing native management authentication")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /scope/v1/internal/e2b/sandboxes/sbx-one/pause-state":
			reads.Add(1)
			io.WriteString(w, observed)
		case "POST /scope/v1/internal/e2b/sandboxes/sbx-one/pause":
			writes.Add(1)
			var f map[string]any
			if json.NewDecoder(r.Body).Decode(&f) != nil || len(f) != 3 || f["namespace"] != "scope" || f["uid"] != "uid-one" || f["generation"] != float64(7) || r.Header.Get("Content-Type") != "application/json" {
				t.Error("wrong fenced payload")
			}
			io.WriteString(w, submitted)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	c := mustNewClient(t, srv.URL+"/scope/v1", nil)
	o, err := c.ObservePause(context.Background(), "sbx-one")
	if err != nil || o == nil || o.Generation != 7 || o.State != native.StateRunning {
		t.Fatalf("observe=%v err=%v", o, err)
	}
	receipt, err := c.PauseSandboxFenced(context.Background(), "sbx-one", fence)
	if err != nil || receipt == nil || receipt.Generation != 8 {
		t.Fatalf("receipt=%v err=%v", receipt, err)
	}
	if reads.Load() != 1 || writes.Load() != 1 {
		t.Fatal("unexpected retry/poll/mutation")
	}
}
func TestPrototypeMalformedProofs(t *testing.T) {
	for _, mutation := range []bool{false, true} {
		base := observed
		if mutation {
			base = submitted
		}
		values := []string{`null`, `{}`, base + `{}`, strings.Replace(base, `"protocol":"e2b-lifecycle-v1"`, `"protocol":"other"`, 1), strings.Replace(base, `"sandboxId":"sbx-one"`, `"sandboxId":"other"`, 1), strings.Replace(base, `"generation":`, `"generation":null,"generation":`, 1), strings.Replace(base, `"uid":"uid-one"`, `"uid":null`, 1), strings.Replace(base, `"generation":`, `"generation":7.0,"ignored":`, 1)}
		if mutation {
			values = append(values, strings.Replace(base, `"generation":8`, `"generation":7`, 1), strings.Replace(base, `"preGeneration":7`, `"preGeneration":6`, 1))
		} else {
			values = append(values, strings.Replace(base, `"deleting":false,`, ``, 1), strings.Replace(base, `"ownership":{}`, `"ownership":{"a":"1","a":"2"}`, 1), strings.Replace(base, `"released":false`, `"released":null`, 1))
		}
		for i, raw := range values {
			t.Run(fmt.Sprintf("mutation=%v/%d", mutation, i), func(t *testing.T) {
				var count atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count.Add(1); io.WriteString(w, raw) }))
				defer srv.Close()
				c := mustNewClient(t, srv.URL+"/v1", nil)
				var err error
				if mutation {
					_, err = c.PauseSandboxFenced(context.Background(), "sbx-one", fence)
				} else {
					_, err = c.ObservePause(context.Background(), "sbx-one")
				}
				if !native.IsAmbiguous(err) || count.Load() != 1 {
					t.Fatalf("err=%v requests=%d", err, count.Load())
				}
			})
		}
	}
}
func TestPrototypeNoReplayOrRedirectOnFailure(t *testing.T) {
	for _, status := range []int{202, 204, 302, 400, 401, 403, 404, 408, 409, 412, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var hits, target atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { target.Add(1) }))
			defer other.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Location", other.URL)
				w.WriteHeader(status)
				io.WriteString(w, `{"message":"secret"}`)
			}))
			defer srv.Close()
			_, err := mustNewClient(t, srv.URL+"/v1", nil).PauseSandboxFenced(context.Background(), "sbx-one", fence)
			if err == nil || hits.Load() != 1 || target.Load() != 0 || strings.Contains(err.Error(), "secret") {
				t.Fatalf("err=%v hits=%d target=%d", err, hits.Load(), target.Load())
			}
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { conn, _, _ := w.(http.Hijacker).Hijack(); conn.Close() }))
	defer srv.Close()
	if _, err := mustNewClient(t, srv.URL+"/v1", nil).PauseSandboxFenced(context.Background(), "sbx-one", fence); !native.IsAmbiguous(err) {
		t.Fatalf("lost response err=%v", err)
	}
}
