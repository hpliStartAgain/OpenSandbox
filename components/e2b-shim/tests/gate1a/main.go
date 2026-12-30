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

// Command gate1a runs a single-replica shim for the isolated Gate 1a lab.
// The normal CLI and its service subcommands remain independent of this test.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/envdinit"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/router"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/service"
)

const drain = 3 * time.Second // Within the verifier's five-second termination window.

var (
	errArguments     = errors.New("invalid arguments")
	errConfiguration = errors.New("invalid configuration")
	errSetup         = errors.New("handler setup failed")
)

// The verifier discards stderr but records the exit code on startup failure.
// Keep the messages independent of all input values and wrapped errors.
func failure(err error) (int, string) {
	var op *net.OpError
	switch {
	case errors.Is(err, errArguments):
		return 2, errArguments.Error()
	case errors.Is(err, errConfiguration):
		return 3, errConfiguration.Error()
	case errors.As(err, &op) && op.Op == "listen":
		return 4, "listener bind failed"
	case errors.Is(err, errSetup):
		return 5, errSetup.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return 6, "shutdown incomplete"
	default:
		return 1, "serve failed"
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		code, message := failure(err)
		fmt.Fprintln(os.Stderr, "Gate 1a lab:", message)
		os.Exit(code)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errArguments
	}
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "verifier configuration")
	control := flags.String("listen", "", "adapter address")
	data := flags.String("router-listen", "", "router address")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *path == "" {
		return errArguments
	}
	for _, address := range []string{*control, *data} {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Addr().String() != "127.0.0.1" || ap.Port() < 1024 || ap.String() != address {
			return errArguments
		}
	}
	if *control == *data {
		return errArguments
	}
	cfg, err := config.Load(config.Source{Path: *path, Listen: control, LookupEnv: labEnv})
	if err != nil {
		return errConfiguration
	}
	endpoint, err := url.Parse(cfg.NativeAPIURL)
	if err != nil || endpoint.Hostname() != "127.0.0.1" || endpoint.Port() == "" || endpoint.EscapedPath() != "/v1" {
		return errConfiguration
	}
	// Bind both before serving either. A port collision must leave no partial lab.
	api, err := net.Listen("tcp4", *control)
	if err != nil {
		return err
	}
	defer api.Close()
	sandbox, err := net.Listen("tcp4", *data)
	if err != nil {
		return err
	}
	defer sandbox.Close()
	return serve(ctx, cfg, api, sandbox)
}

// Only the verifier's references may use the environment. Ignore ambient
// E2B_SHIM_* overrides that would change the reviewed configuration.
func labEnv(name string) (string, bool) {
	switch name {
	case "E10_ADAPTER_KEY", "E10_NATIVE_API_KEY", "E10_HMAC_KEY":
		return os.LookupEnv(name)
	}
	return "", false
}

func withHealth(next http.Handler) http.Handler {
	health := service.NewHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Do not pass the data plane through a mux that cleans paths.
		if r.URL.EscapedPath() == config.HealthPath {
			health.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func serve(ctx context.Context, cfg *config.Config, api, sandbox net.Listener) error {
	client, err := native.NewClient(native.ClientConfig{BaseURL: cfg.NativeAPIURL, APIKey: cfg.NativeAPIKey})
	if err != nil {
		return errSetup
	}
	routes, err := router.New(router.Options{Config: cfg, Native: client})
	if err != nil {
		return errSetup
	}
	control, err := newLabAdapter(adapter.Options{
		Config: cfg, Native: client, Initializer: envdinit.New(nil), Admission: routes,
	})
	if err != nil {
		return errSetup
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- service.Serve(ctx, api, withHealth(control), drain) }()
	go func() { done <- service.Serve(ctx, sandbox, withHealth(routes), drain) }()
	first := <-done
	cancel()
	return errors.Join(first, <-done)
}

func newLabAdapter(opts adapter.Options) (*adapter.Handler, error) {
	// This cold-start experiment extends the post-allocation budget only.
	opts.ReadinessTimeout = 165 * time.Second
	return adapter.New(opts)
}
