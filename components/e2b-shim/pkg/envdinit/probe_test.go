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

package envdinit_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/envdinit"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func TestProbePreservesOriginalTokenAndNativeScopeWithoutInit(t *testing.T) {
	for _, mode := range []string{"success", "irrelevant version header", "wrong token", "unprotected", "redirect", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			var hits, mutations, targetHits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits.Add(1) }))
			defer target.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != "GET" {
					mutations.Add(1)
				}
				if r.URL.RequestURI() != "/native%20scope/metrics?signature=fake" || r.Header.Get("X-Native-Route") != "scope" || r.Host != "route.internal" {
					t.Error("native scope not preserved")
				}
				if mode == "redirect" {
					http.Redirect(w, r, target.URL, 302)
					return
				}
				if mode == "timeout" {
					<-r.Context().Done()
					return
				}
				if mode == "unprotected" {
					w.WriteHeader(200)
					return
				}
				if r.Header.Get("X-Access-Token") == "original" && mode != "wrong token" {
					version := "0.8.0"
					if mode == "irrelevant version header" {
						version = "0.9.0"
					}
					if mode == "irrelevant version header" {
						w.Header().Set("X-Envd-Version", version)
					}
					w.WriteHeader(200)
				} else {
					w.WriteHeader(401)
				}
			}))
			defer srv.Close()
			client := envdinit.New(nil)
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			got, err := client.Probe(ctx, adapter.EnvdInitRequest{AccessToken: "original", ExpectedEnvdVersion: "0.8.0",
				Endpoint: &native.Endpoint{URL: srv.URL + "/native%20scope?signature=fake", Headers: map[string]string{"Host": "route.internal", "X-Native-Route": "scope", "X-Access-Token": "must-strip"}}})
			if mode == "success" || mode == "irrelevant version header" {
				if err != nil || got == nil || got.EnvdVersion != "" || hits.Load() != 2 {
					t.Fatalf("got=%v err=%v hits=%d", got, err, hits.Load())
				}
			} else if got != nil || err == nil {
				t.Fatal("probe accepted invalid existing daemon")
			}
			if mode == "timeout" && !errors.Is(err, envdinit.ErrAmbiguous) {
				t.Fatalf("timeout err=%v", err)
			}
			if mutations.Load() != 0 || targetHits.Load() != 0 {
				t.Fatal("probe mutated or followed redirect")
			}
		})
	}
}
