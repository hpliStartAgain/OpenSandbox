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

package service

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

const (
	readinessTimeout  = 2 * time.Second
	readinessCacheTTL = time.Second
)

// Operations owns process-local metrics and private readiness. Configuration
// is validated once, as at startup; secrets are not reloaded or rotated here.
// Each role has its own instance, with no global registry or extra service.
type Operations struct {
	role, prefix string
	key          config.Secret
	check        func(context.Context) error
	mu           sync.Mutex
	metrics      [2][operationCount][resultCount]observation
	lastClass    string
	ready        bool
	stopped      atomic.Bool
	checked      time.Time
	checking     chan struct{}
}

// ValidateOperationsListen allows only literal loopback addresses. Empty means
// disabled. DNS names, wildcards and public interfaces cannot expose operations.
func ValidateOperationsListen(addr string) error {
	if addr == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("operations listen: must be loopback IP:port")
	}
	ip := net.ParseIP(host)
	n, err := strconv.ParseUint(port, 10, 16)
	if ip == nil || !ip.IsLoopback() || err != nil || strconv.FormatUint(n, 10) != port {
		return errors.New("operations listen: must be loopback IP and decimal port")
	}
	return nil
}

// NewOperations requires the same validated local protection configuration as
// the user service and an authenticated native read check. No values are echoed.
func NewOperations(role string, cfg *config.Config, check func(context.Context) error) (*Operations, error) {
	if cfg == nil || check == nil || (role != "adapter" && role != "router" && role != "serve") {
		return nil, errors.New("operations: role, config and native check are required")
	}
	snapshot := *cfg
	if err := snapshot.Validate(); err != nil {
		return nil, errors.New("operations: invalid protected configuration")
	}
	if snapshot.OperationsAPIKey.IsZero() || snapshot.AdapterAPIKey.Equal(snapshot.OperationsAPIKey.Reveal()) || snapshot.NativeAPIKey.Equal(snapshot.OperationsAPIKey.Reveal()) || snapshot.HMACKey.Equal(snapshot.OperationsAPIKey.Reveal()) {
		return nil, errors.New("operations: independent read-only operations_api_key is required")
	}
	return &Operations{role: role, prefix: snapshot.CompatPrefix, key: snapshot.OperationsAPIKey, check: check, lastClass: "unknown"}, nil
}

// Stop makes readiness fail during process drain; it does not revoke streams.
func (o *Operations) Stop() { o.stopped.Store(true) }

// Handler must be served only on the validated private listener. Both endpoints
// require the independent operations X-API-KEY, including on the router. Exact paths
// and methods avoid redirects, catch-all proxying and path normalization aliases.
func (o *Operations) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		keys := r.Header.Values("X-API-KEY")
		if len(keys) != 1 || !o.key.Equal(keys[0]) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/readyz" && r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/metrics" {
			o.writeMetrics(w)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
		defer cancel()
		if !o.readiness(ctx) {
			class := o.failureClass()
			if ctx.Err() != nil && !o.stopped.Load() {
				class = "transport"
			}
			http.Error(w, "not ready: "+class, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ready\n"))
	})
}

func (o *Operations) readiness(ctx context.Context) bool {
	for {
		if ctx.Err() != nil || o.stopped.Load() {
			return false
		}
		o.mu.Lock()
		if !o.checked.IsZero() && time.Since(o.checked) < readinessCacheTTL {
			ready := o.ready
			o.mu.Unlock()
			return ready && !o.stopped.Load()
		}
		if wait := o.checking; wait != nil {
			o.mu.Unlock()
			select {
			case <-ctx.Done():
				return false
			case <-wait:
				continue
			}
		}
		o.checking = make(chan struct{})
		o.mu.Unlock()
		err := o.check(ctx)
		if ctx.Err() != nil {
			err = native.ReadinessTransport
		}
		ready := err == nil
		o.mu.Lock()
		o.ready, o.checked, o.lastClass = ready, time.Now(), native.ReadinessClass(err)
		close(o.checking)
		o.checking = nil
		o.mu.Unlock()
		return ready && !o.stopped.Load()
	}
}

func (o *Operations) failureClass() string {
	if o.stopped.Load() {
		return "draining"
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.lastClass
}
