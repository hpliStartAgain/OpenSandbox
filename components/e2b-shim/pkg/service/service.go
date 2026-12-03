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

// Package service hosts the HTTP listener and shared liveness check.
package service

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
)

const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 60 * time.Second
	// ShutdownTimeout bounds graceful shutdown after the context is canceled.
	ShutdownTimeout = 10 * time.Second
)

// NewHandler returns a private mux. GET and HEAD on the exact health path
// return 200 (process liveness only, not backend or envd readiness); other
// methods there get 405 and every other path 404.
func NewHandler() http.Handler {
	return NewHandlerWithExtra(nil)
}

// NewHandlerWithExtra returns a private mux serving /healthz plus any routes
// registered by register (for example, the E2B adapter under compat_prefix).
func NewHandlerWithExtra(register func(*http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+config.HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n")) // net/http drops the body for HEAD
	})
	// The method-less pattern is less specific, so GET/HEAD still hit the
	// handler above; every other method on the health path gets 405.
	mux.HandleFunc(config.HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	if register != nil {
		register(mux)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if probePath, unclean := leadingCleanProbePath(r.URL.Path); unclean {
			if probePath != "" {
				probe := r.Clone(r.Context())
				probe.Method = http.MethodGet
				probe.URL = &url.URL{Path: probePath}
				if h, pattern := mux.Handler(probe); pattern != "" {
					h.ServeHTTP(w, r)
					return
				}
			}
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// leadingCleanProbePath reports whether p contains empty, "." or ".." segments
// that net/http.ServeMux would redirect (301/307). When unclean, it returns a
// probe path under the leading clean prefix so subtree handlers (such as the
// compatibility adapter) can reject or classify the raw request without redirects.
func leadingCleanProbePath(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") {
		return "", true
	}
	if p == "/" {
		return "", false
	}
	segs := strings.Split(p[1:], "/")
	for i, seg := range segs {
		if seg == "" && i == len(segs)-1 {
			continue
		}
		if seg == "" || seg == "." || seg == ".." {
			if i == 0 {
				return "", true
			}
			return "/" + strings.Join(segs[:i], "/") + "/_", true
		}
	}
	return "", false
}

// Serve runs handler on ln until ctx is canceled, then shuts down within
// shutdownTimeout. A shutdown triggered by ctx is not an error.
func Serve(ctx context.Context, ln net.Listener, handler http.Handler, shutdownTimeout time.Duration) error {
	return serve(ctx, ln, handler, shutdownTimeout, false)
}

// ServeRouter accepts HTTP/1.1 and unencrypted HTTP/2 behind operator TLS termination.
func ServeRouter(ctx context.Context, ln net.Listener, handler http.Handler, shutdownTimeout time.Duration) error {
	return serve(ctx, ln, handler, shutdownTimeout, true)
}

func serve(ctx context.Context, ln net.Listener, handler http.Handler, shutdownTimeout time.Duration, h2c bool) error {
	srv := &http.Server{
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
	}
	if h2c {
		srv.Protocols = new(http.Protocols)
		srv.Protocols.SetHTTP1(true)
		srv.Protocols.SetUnencryptedHTTP2(true)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		<-serveErr
		return err
	}
	if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// DrainingHandler is implemented by the real shared data-plane admission owner.
type DrainingHandler interface {
	http.Handler
	Shutdown(context.Context) error
}

// ServeCoLocated owns two listeners and one admission owner. Either listener's
// failure stops both; shutdown denies/cancels data traffic before waiting for
// servers. The caller binds both listeners before invoking this function.
func ServeCoLocated(ctx context.Context, control, data net.Listener, adapter http.Handler, router DrainingHandler, timeout time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- Serve(ctx, control, adapter, timeout) }()
	go func() { results <- ServeRouter(ctx, data, router, timeout) }()
	var first error
	count := 0
	select {
	case first = <-results:
		count++
	case <-ctx.Done():
	}
	cancel()
	drainCtx, stop := context.WithTimeout(context.Background(), timeout)
	defer stop()
	err := errors.Join(first, router.Shutdown(drainCtx))
	for count < 2 {
		err = errors.Join(err, <-results)
		count++
	}
	return err
}
