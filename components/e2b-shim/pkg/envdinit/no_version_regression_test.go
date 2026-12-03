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
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/envdinit"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func TestNormalMetricsWithoutVersionHeader(t *testing.T) {
	var reads, inits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/metrics" {
			inits.Add(1)
			w.WriteHeader(500)
			return
		}
		reads.Add(1)
		if r.Header.Get("X-Access-Token") == "original" {
			w.WriteHeader(200)
		} else {
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()
	_, err := envdinit.New(nil).Probe(context.Background(), adapter.EnvdInitRequest{AccessToken: "original", ExpectedEnvdVersion: "0.8.0", Endpoint: &native.Endpoint{URL: srv.URL}})
	if err != nil {
		t.Fatalf("normal authenticated metrics without version header rejected: %v", err)
	}
	if reads.Load() != 2 || inits.Load() != 0 {
		t.Fatal("expected original-token/no-token checks and no init")
	}
}
