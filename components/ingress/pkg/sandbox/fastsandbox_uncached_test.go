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

package sandbox

import (
	"context"
	fastpathv2 "github.com/alibaba/opensandbox/ingress/pkg/fastpath/v2"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFastSandboxDisabledCacheDoesNotRetainSuccessfulRoutes(t *testing.T) {
	r := &fakeFastPathResolver{now: time.Now()}
	p := NewFastSandboxProviderWithResolver(r, time.Second, fastpathv2.EndpointAccessMode_DIRECT_FASTLET_PROXY)
	p.DisableRouteCache()
	for _, ns := range []string{"tenant-a", "tenant-b"} {
		for i := 0; i < 2; i++ {
			_, err := p.ResolveEndpoint(context.Background(), EndpointTarget{Namespace: ns, SandboxID: "same-id", Port: 8080})
			require.NoError(t, err)
		}
	}
	require.Len(t, r.requests, 4)
	require.Empty(t, p.cache)
}

func TestFastSandboxDisabledCacheConcurrentLoad(t *testing.T) {
	var calls atomic.Int32
	r := fastPathResolverFunc(func(context.Context, *fastpathv2.ResolveEndpointRequest, ...grpc.CallOption) (*fastpathv2.ResolveEndpointResponse, error) {
		calls.Add(1)
		return &fastpathv2.ResolveEndpointResponse{ProxyEndpoint: "http://fixture/route", RequiredHeaders: map[string]string{FastSandboxCredential: "unit-opaque-authority"}, ExpiresAtUnixSeconds: time.Now().Add(time.Minute).Unix()}, nil
	})
	p := NewFastSandboxProviderWithResolver(r, time.Second, fastpathv2.EndpointAccessMode_DIRECT_FASTLET_PROXY)
	p.DisableRouteCache()
	const requests = 32
	var wg sync.WaitGroup
	errs := make(chan error, requests)
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.ResolveEndpoint(context.Background(), EndpointTarget{Namespace: "tenant-a", SandboxID: "same-id", Port: 8080})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, requests, calls.Load())
	require.Empty(t, p.cache)
}

func TestFastSandboxDisabledCacheHonorsCancellationAndRPCDeadline(t *testing.T) {
	r := fastPathResolverFunc(func(ctx context.Context, _ *fastpathv2.ResolveEndpointRequest, _ ...grpc.CallOption) (*fastpathv2.ResolveEndpointResponse, error) {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	})
	p := NewFastSandboxProviderWithResolver(r, 20*time.Millisecond, fastpathv2.EndpointAccessMode_DIRECT_FASTLET_PROXY)
	p.DisableRouteCache()
	target := EndpointTarget{Namespace: "tenant-a", SandboxID: "id", Port: 8080}
	started := time.Now()
	_, err := p.ResolveEndpoint(context.Background(), target)
	require.ErrorIs(t, err, ErrSandboxNotReady)
	require.Less(t, time.Since(started), time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.ResolveEndpoint(ctx, target)
	require.Error(t, err)
	require.Empty(t, p.cache)
}
