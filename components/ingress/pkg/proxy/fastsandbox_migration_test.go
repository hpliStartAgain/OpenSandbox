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

package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fastpathv2 "github.com/alibaba/opensandbox/ingress/pkg/fastpath/v2"
	"github.com/alibaba/opensandbox/ingress/pkg/routescope"
	"github.com/alibaba/opensandbox/ingress/pkg/sandbox"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// All authorities below are static local fixtures, never runtime credentials.
type migrationResolver struct {
	mu               sync.Mutex
	upstream         string
	fixtureAuthority string
	calls            int
	unavailable      bool
}

func (r *migrationResolver) ResolveEndpoint(_ context.Context, req *fastpathv2.ResolveEndpointRequest, _ ...grpc.CallOption) (*fastpathv2.ResolveEndpointResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if req.GetSandbox().GetNamespacedName().GetNamespace() != "tenant-a" || req.GetSandbox().GetNamespacedName().GetName() != "sandbox-123" || req.GetTarget().GetPort() != 44772 {
		return nil, status.Error(codes.InvalidArgument, "fixture scope mismatch")
	}
	if r.unavailable {
		return nil, status.Error(codes.Unavailable, "fixture resolver unavailable")
	}
	return &fastpathv2.ResolveEndpointResponse{
		ProxyEndpoint:        r.upstream + "/route",
		RequiredHeaders:      map[string]string{sandbox.FastSandboxCredential: r.fixtureAuthority},
		ExpiresAtUnixSeconds: time.Now().Add(5 * time.Minute).Unix(),
	}, nil
}

func newMigrationFixtureProvider(r *migrationResolver) *sandbox.FastSandboxProvider {
	p := sandbox.NewFastSandboxProviderWithResolver(r, time.Second, fastpathv2.EndpointAccessMode_DIRECT_FASTLET_PROXY)
	p.DisableRouteCache()
	return p
}

func migrationRequest(mode Mode, method string) *http.Request {
	path := "/a%2Fb?watch=true&x=%2F"
	if mode == ModeURI {
		path = "/" + fsbScopeVector + path
	}
	req := httptest.NewRequest(method, "http://ingress"+path, strings.NewReader("fixture-body"))
	if mode == ModeHeader {
		req.Header.Set(SandboxIngress, fsbScopeVector)
	}
	req.Header.Set("X-Access-Token", "unit-application-authority")
	req.Header.Set(sandbox.FastSandboxCredential, "unit-caller-spoof")
	req.Header.Set("X-Namespace", "tenant-b")
	return req
}

func TestFastSandboxFirstRequestAfterMigrationWithoutReplay(t *testing.T) {
	for _, mode := range []Mode{ModeHeader, ModeURI} {
		t.Run(string(mode), func(t *testing.T) {
			var migrated atomic.Bool
			var aHits, bHits, mutations atomic.Int32
			handler := func(which string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					if which == "A" {
						aHits.Add(1)
					} else {
						bHits.Add(1)
					}
					if r.Header.Get(sandbox.FastSandboxCredential) != "unit-upstream-"+which || r.Header.Get("X-Access-Token") != "unit-application-authority" || r.Header.Get(SandboxIngress) != "" {
						t.Error("fixture credential boundary changed")
					}
					if r.URL.EscapedPath() != "/route/a%2Fb" || r.URL.RawQuery != "watch=true&x=%2F" {
						t.Error("fixture path or query changed")
					}
					if which == "A" && migrated.Load() {
						w.Header().Set(sandbox.FastSandboxProxyError, "stale_route")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					if r.Method == http.MethodPost {
						body, err := io.ReadAll(r.Body)
						if err != nil || string(body) != "fixture-body" {
							t.Error("fixture body changed")
						}
						mutations.Add(1)
						w.WriteHeader(http.StatusCreated)
					} else {
						w.WriteHeader(http.StatusNoContent)
					}
				}
			}
			a := httptest.NewServer(handler("A"))
			defer a.Close()
			b := httptest.NewServer(handler("B"))
			defer b.Close()
			resolver := &migrationResolver{upstream: a.URL, fixtureAuthority: "unit-upstream-A"}
			provider := newMigrationFixtureProvider(resolver)
			ingress := NewProxy(context.Background(), provider, mode, nil, nil, &routescope.Verifier{Keys: map[string][]byte{"k": []byte("shared-secret")}})
			warm := httptest.NewRecorder()
			ingress.ServeHTTP(warm, migrationRequest(mode, http.MethodGet))
			require.Equal(t, http.StatusNoContent, warm.Code)
			resolver.mu.Lock()
			resolver.upstream = b.URL
			resolver.fixtureAuthority = "unit-upstream-B"
			resolver.mu.Unlock()
			migrated.Store(true)
			first := httptest.NewRecorder()
			ingress.ServeHTTP(first, migrationRequest(mode, http.MethodPost))
			require.Equal(t, http.StatusCreated, first.Code)
			require.EqualValues(t, 1, aHits.Load())
			require.EqualValues(t, 1, bHits.Load())
			require.EqualValues(t, 1, mutations.Load())
			require.Equal(t, 2, resolver.calls)
		})
	}
}

func TestFastSandboxUncachedResolverFailureNeverFallsBackOrForwards(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(http.StatusNoContent) }))
	defer backend.Close()
	resolver := &migrationResolver{upstream: backend.URL, fixtureAuthority: "unit-upstream-A"}
	provider := newMigrationFixtureProvider(resolver)
	ingress := NewProxy(context.Background(), provider, ModeHeader, nil, nil, &routescope.Verifier{Keys: map[string][]byte{"k": []byte("shared-secret")}})
	warm := httptest.NewRecorder()
	ingress.ServeHTTP(warm, migrationRequest(ModeHeader, http.MethodGet))
	require.Equal(t, http.StatusNoContent, warm.Code)
	resolver.mu.Lock()
	resolver.unavailable = true
	resolver.mu.Unlock()
	failed := httptest.NewRecorder()
	ingress.ServeHTTP(failed, migrationRequest(ModeHeader, http.MethodPost))
	require.Equal(t, http.StatusServiceUnavailable, failed.Code)
	require.EqualValues(t, 1, hits.Load())
	require.Equal(t, 2, resolver.calls)
	unsigned := httptest.NewRequest(http.MethodPost, "http://ingress/mutate", nil)
	unsigned.Header.Set(SandboxIngress, "sandbox-123-44772")
	rejected := httptest.NewRecorder()
	ingress.ServeHTTP(rejected, unsigned)
	require.Equal(t, http.StatusUnauthorized, rejected.Code)
	require.Equal(t, 2, resolver.calls)
}
