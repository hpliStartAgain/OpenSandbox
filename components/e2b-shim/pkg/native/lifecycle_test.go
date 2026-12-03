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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

type lifecycleMutation struct {
	op, suffix string
	status     int
	body       string
	call       func(*native.Client, context.Context, string) error
}

func lifecycleMutations() []lifecycleMutation {
	return []lifecycleMutation{
		{"pause_sandbox", "/pause", http.StatusAccepted, "", (*native.Client).PauseSandbox},
		{"resume_sandbox", "/resume", http.StatusAccepted, "", (*native.Client).ResumeSandbox},
		{"renew_expiration", "/renew-expiration", http.StatusOK, `{"expiresAt":"2099-01-01T00:00:00Z"}`, func(c *native.Client, ctx context.Context, id string) error {
			_, err := c.RenewExpiration(ctx, id, time.Now().Add(time.Hour))
			return err
		}},
	}
}

func TestNativeLifecycleMutationContract(t *testing.T) {
	for _, tc := range lifecycleMutations() {
		t.Run(tc.op, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != http.MethodPost || r.URL.EscapedPath() != "/scope/v1/sandboxes/sbx%25one"+tc.suffix || r.URL.RawQuery != "" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
				}
				if r.Header.Get("OPEN-SANDBOX-API-KEY") != fakeNativeAPIKey || r.Header.Get("Accept") != "application/json" {
					t.Error("missing native authentication or Accept header")
				}
				body, _ := io.ReadAll(r.Body)
				if tc.suffix != "/renew-expiration" && (len(body) != 0 || r.Header.Get("Content-Type") != "") {
					t.Error("pause/resume must send no JSON payload or options")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			client := mustNewClient(t, srv.URL+"/scope/v1", nil)
			if err := tc.call(client, context.Background(), "sbx%one"); err != nil {
				t.Fatalf("call: %v", err)
			}
			if hits.Load() != 1 {
				t.Fatalf("requests=%d; expected a single mutation and no polling", hits.Load())
			}
		})
	}
}

func TestRenewExpirationAbsoluteDeadlineAndActualResponse(t *testing.T) {
	// Shortening/extension and profile limits belong to the caller. Do not apply
	// the create minimum, round, or recompute a relative timeout in this client.
	for _, delta := range []time.Duration{10 * time.Second, 24 * time.Hour} {
		t.Run(delta.String(), func(t *testing.T) {
			deadline := time.Now().Add(delta).In(time.FixedZone("offset", 8*60*60))
			actual := deadline.UTC().Truncate(time.Second)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("request JSON: %v", err)
				}
				if r.Header.Get("Content-Type") != "application/json" || len(body) != 1 || string(body["expiresAt"]) != `"`+deadline.UTC().Format(time.RFC3339Nano)+`"` {
					t.Errorf("expected exact absolute UTC deadline, got %s", body["expiresAt"])
				}
				_ = json.NewEncoder(w).Encode(map[string]time.Time{"expiresAt": actual})
			}))
			defer srv.Close()
			client := mustNewClient(t, srv.URL+"/v1", nil)
			got, err := client.RenewExpiration(context.Background(), "sbx-one", deadline)
			if err != nil || got == nil || !got.ExpiresAt.Equal(actual) {
				t.Fatalf("result=%v err=%v, expected server-returned deadline", got, err)
			}
		})
	}
}

func TestNativeLifecycleMutationErrorsNoReplay(t *testing.T) {
	for _, tc := range lifecycleMutations() {
		for _, status := range []int{200, 201, 202, 204, 302, 400, 401, 403, 404, 408, 409, 422, 429, 500, 502, 503, 504} {
			if status == tc.status {
				continue
			}
			t.Run(fmt.Sprintf("%s/%d", tc.op, status), func(t *testing.T) {
				var hits, targetHits atomic.Int32
				target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits.Add(1) }))
				defer target.Close()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					w.Header().Set("Location", target.URL)
					w.Header().Set("X-Request-ID", "req-lifecycle")
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "NATIVE_REJECTED", "message": fakeNativeAPIKey})
				}))
				defer srv.Close()
				client := mustNewClient(t, srv.URL+"/v1", nil)
				err := tc.call(client, context.Background(), "sbx-one")
				want := native.OutcomeAmbiguous
				if status >= 400 && status < 500 && status != 408 {
					want = native.OutcomeDefiniteFailure
				}
				var ce *native.CallError
				if !errors.As(err, &ce) || ce.Operation != tc.op || ce.HTTPStatus != status || ce.RequestID != "req-lifecycle" || native.ClassifyError(err) != want {
					t.Fatalf("err=%v; expected status=%d class=%s", err, status, want)
				}
				encoded, _ := json.Marshal(err)
				if strings.Contains(fmt.Sprintf("%+v %#v %s", err, err, encoded), fakeNativeAPIKey) {
					t.Fatal("credential leaked in formatted error")
				}
				if native.IsNotFound(err) != (status == 404) || native.IsConflict(err) != (status == 409) || hits.Load() != 1 || targetHits.Load() != 0 {
					t.Fatal("classification, zero replay, or redirect policy violated")
				}
			})
		}
	}
}

func TestRenewExpirationMalformedSuccessIsAmbiguous(t *testing.T) {
	for _, body := range []string{"", "{", "null", "{}", `{"expiresAt":null}`, `{"expiresAt":"invalid"}`, `{"expiresAt":5}`, `{"expiresAt":"0001-01-01T00:00:00Z"}`, strings.Repeat("x", (1<<20)+1)} {
		t.Run(fmt.Sprintf("body-%d", len(body)), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("X-Request-ID", "req-malformed")
				_, _ = io.WriteString(w, body)
			}))
			defer srv.Close()
			client := mustNewClient(t, srv.URL+"/v1", nil)
			got, err := client.RenewExpiration(context.Background(), "sbx-one", time.Now().Add(time.Hour))
			var ce *native.CallError
			if got != nil || !native.IsAmbiguous(err) || !errors.As(err, &ce) || ce.HTTPStatus != 200 || ce.RequestID != "req-malformed" || hits.Load() != 1 {
				t.Fatalf("result=%v err=%v hits=%d", got, err, hits.Load())
			}
		})
	}
}

func TestNativeLifecycleMutationLostResponseNoReplay(t *testing.T) {
	for _, tc := range lifecycleMutations() {
		for _, rawHead := range []string{"", fmt.Sprintf("HTTP/1.1 %d Accepted\r\nContent-Length: 120\r\n\r\n{", tc.status)} {
			t.Run(fmt.Sprintf("%s/partial-%t", tc.op, rawHead != ""), func(t *testing.T) {
				var hits atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet {
						_, _ = io.WriteString(w, `{"id":"sbx-one","status":{"state":"Running"}}`)
						return
					}
					hits.Add(1) // Server may have executed the mutation before disconnect.
					hijackAndDrop(t, w, rawHead)
				}))
				defer srv.Close()
				client := mustNewClient(t, srv.URL+"/v1", nil)
				if _, err := client.GetSandbox(context.Background(), "sbx-one"); err != nil {
					t.Fatal(err)
				}
				if err := tc.call(client, context.Background(), "sbx-one"); !native.IsAmbiguous(err) || hits.Load() != 1 {
					t.Fatalf("err=%v executions=%d", err, hits.Load())
				}
			})
		}
	}
}

func TestNativeLifecycleMutationTimeoutAfterServerReceipt(t *testing.T) {
	for _, tc := range lifecycleMutations() {
		for _, clientTimeout := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/client-timeout-%t", tc.op, clientTimeout), func(t *testing.T) {
				var hits atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					hits.Add(1)
					select {
					case <-r.Context().Done():
					case <-time.After(2 * time.Second):
					}
				}))
				defer srv.Close()
				client := mustNewClient(t, srv.URL+"/v1", nil)
				budget := time.Second
				if clientTimeout {
					client = mustNewClient(t, srv.URL+"/v1", func(cfg *native.ClientConfig) { cfg.RequestTimeout = 50 * time.Millisecond })
				} else {
					budget = 50 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(context.Background(), budget)
				defer cancel()
				err := tc.call(client, ctx, "sbx-one")
				if !native.IsAmbiguous(err) || !errors.Is(err, context.DeadlineExceeded) || hits.Load() != 1 {
					t.Fatalf("err=%v hits=%d", err, hits.Load())
				}
			})
		}
	}
}

func TestNativeLifecycleMutationValidationNoRequests(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	client := mustNewClient(t, srv.URL+"/v1", nil)
	for _, tc := range lifecycleMutations() {
		for _, id := range []string{"", ".", "..", "a/b", `a\b`, "a?b", "a#b", "sbx 1", "sbx\n1", "sbx\x001", "\xff"} {
			if err := tc.call(client, context.Background(), id); !errors.Is(err, native.ErrInvalidArgument) || !native.IsDefiniteFailure(err) {
				t.Errorf("%s: expected invalid sandboxID, got %v", tc.op, err)
			}
		}
		for _, c := range []*native.Client{nil, {}} {
			if err := tc.call(c, context.Background(), "sbx-one"); !errors.Is(err, native.ErrInvalidArgument) {
				t.Errorf("%s: expected uninitialized client error, got %v", tc.op, err)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := tc.call(client, ctx, "sbx-one"); !errors.Is(err, context.Canceled) || !native.IsAmbiguous(err) {
			t.Errorf("%s: canceled context err=%v", tc.op, err)
		}
		if err := tc.call(client, nil, "sbx-one"); !native.IsAmbiguous(err) {
			t.Errorf("%s: nil context err=%v", tc.op, err)
		}
	}
	for _, deadline := range []time.Time{{}, time.Now().Add(-time.Second), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := client.RenewExpiration(context.Background(), "sbx-one", deadline); !errors.Is(err, native.ErrInvalidArgument) || !native.IsDefiniteFailure(err) {
			t.Errorf("expected invalid deadline, got %v", err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("validation sent %d requests", hits.Load())
	}
}
