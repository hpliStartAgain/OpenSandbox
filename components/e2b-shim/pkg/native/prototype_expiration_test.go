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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func expirationFence() native.ExpirationFence {
	old := time.Now().Add(20 * time.Second)
	return native.ExpirationFence{PauseFence: native.PauseFence{Namespace: "ns", UID: "uid", Generation: 7}, ExpectedExpiresAt: old, ExpiresAt: old.Add(time.Minute).UTC().Truncate(time.Second)}
}
func expirationReceipt(f native.ExpirationFence) map[string]any {
	return map[string]any{"protocol": native.ExpirationProtocol, "sandboxId": "sbx-1", "namespace": f.Namespace, "uid": f.UID, "preGeneration": f.Generation, "generation": f.Generation + 1,
		"state": "Running", "previousExpiresAt": f.ExpectedExpiresAt, "expiresAt": f.ExpiresAt, "checkpointIdentity": nil}
}
func TestExpirationFencedWireAndNoReplay(t *testing.T) {
	f := expirationFence()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != "POST" || r.URL.RequestURI() != "/v1/internal/e2b/sandboxes/sbx-1/expiration" || r.Header.Get("OPEN-SANDBOX-API-KEY") != fakeNativeAPIKey {
			t.Error("bad authenticated conditional route")
		}
		var body map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 6 {
			t.Error("bad request shape")
		}
		if string(body["state"]) != `"Running"` || string(body["expectedExpiresAt"]) != `"`+f.ExpectedExpiresAt.UTC().Format(time.RFC3339Nano)+`"` || string(body["expiresAt"]) != `"`+f.ExpiresAt.Format(time.RFC3339)+`"` {
			t.Error("deadline changed or state not bound")
		}
		_ = json.NewEncoder(w).Encode(expirationReceipt(f))
	}))
	defer srv.Close()
	got, err := mustNewClient(t, srv.URL+"/v1", nil).ExtendExpirationFenced(context.Background(), "sbx-1", f)
	if err != nil || got == nil || got.Generation != 8 || hits.Load() != 1 {
		t.Fatalf("receipt=%v err=%v hits=%d", got, err, hits.Load())
	}
}
func TestExpirationFencedBadOrLostReceipt(t *testing.T) {
	for _, mode := range []string{"drop", "partial", "malformed", "protocol", "uid", "generation", "previous", "target", "state", "checkpoint", "unknown", "null", "412", "503", "202"} {
		t.Run(mode, func(t *testing.T) {
			f := expirationFence()
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if mode == "drop" {
					hijackAndDrop(t, w, "")
					return
				}
				if mode == "partial" {
					hijackAndDrop(t, w, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{")
					return
				}
				if mode == "malformed" {
					_, _ = io.WriteString(w, "{")
					return
				}
				if mode == "null" {
					_, _ = io.WriteString(w, "null")
					return
				}
				receipt := expirationReceipt(f)
				switch mode {
				case "protocol":
					receipt["protocol"] = native.LifecycleProtocol
				case "uid":
					receipt["uid"] = "other"
				case "generation":
					receipt["generation"] = 9
				case "previous":
					receipt["previousExpiresAt"] = f.ExpectedExpiresAt.Add(time.Nanosecond)
				case "target":
					receipt["expiresAt"] = f.ExpiresAt.Add(time.Second)
				case "state":
					receipt["state"] = "Paused"
				case "checkpoint":
					receipt["checkpointIdentity"] = "sha256:unexpected"
				case "unknown":
					receipt["ignored"] = true
				case "412":
					w.WriteHeader(412)
				case "503":
					w.WriteHeader(503)
				case "202":
					w.WriteHeader(202)
				}
				_ = json.NewEncoder(w).Encode(receipt)
			}))
			defer srv.Close()
			got, err := mustNewClient(t, srv.URL+"/v1", nil).ExtendExpirationFenced(context.Background(), "sbx-1", f)
			if got != nil || err == nil || hits.Load() != 1 {
				t.Fatalf("got=%v err=%v hits=%d", got, err, hits.Load())
			}
			if mode == "412" {
				if !native.IsDefiniteFailure(err) {
					t.Fatal("precondition not definite")
				}
			} else if !native.IsAmbiguous(err) {
				t.Fatal("bad/lost receipt not ambiguous")
			}
			if strings.Contains(err.Error(), fakeNativeAPIKey) {
				t.Fatal("credential leaked")
			}
		})
	}
}
func TestExpirationFencedRejectsInvalidPreimageBeforeHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := mustNewClient(t, srv.URL+"/v1", nil)
	for _, bad := range []string{"uid", "generation", "old zero", "old past", "shorten", "equal", "fractional target"} {
		f := expirationFence()
		switch bad {
		case "uid":
			f.UID = ""
		case "generation":
			f.Generation = 0
		case "old zero":
			f.ExpectedExpiresAt = time.Time{}
		case "old past":
			f.ExpectedExpiresAt = time.Now().Add(-time.Second)
		case "shorten":
			f.ExpiresAt = f.ExpectedExpiresAt.Add(-time.Second)
		case "equal":
			f.ExpiresAt = f.ExpectedExpiresAt
		case "fractional target":
			f.ExpiresAt = f.ExpiresAt.Add(time.Nanosecond)
		}
		if _, err := c.ExtendExpirationFenced(context.Background(), "sbx-1", f); !errors.Is(err, native.ErrInvalidArgument) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("invalid fence sent request")
	}
}

func TestExpirationReceiptReportsPendingRatherThanEchoingRunning(t *testing.T) {
	f := expirationFence()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receipt := expirationReceipt(f)
		receipt["state"] = "Pending"
		_ = json.NewEncoder(w).Encode(receipt)
	}))
	defer srv.Close()
	receipt, err := mustNewClient(t, srv.URL+"/v1", nil).ExtendExpirationFenced(context.Background(), "sbx-1", f)
	if err != nil || receipt == nil || receipt.State != native.StatePending {
		t.Fatalf("receipt=%v err=%v", receipt, err)
	}
}
