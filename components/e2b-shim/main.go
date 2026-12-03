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

// Command e2b-shim serves the optional OSEP-0027 lifecycle adapter or envd router.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/admissionipc"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/envdinit"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/router"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/service"
	"github.com/alibaba/opensandbox/internal/version"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

const usage = `Usage: e2b-shim <command> [flags]

Optional OpenSandbox E2B compatibility component (OSEP-0027).
All service commands also serve unauthenticated GET/HEAD /healthz.

Commands:
  adapter   run the lifecycle adapter
  router    run the thin envd router (HTTP/1.1 and h2c)
  serve     run one co-located adapter/router replica on separate listeners
  version   print build information
  help      print this help

Flags for adapter, router and serve:
  --config string   JSON configuration file (optional)
  --listen string   control/role listen address; overrides environment/file
  --router-listen string  data listen address (required for serve only)
  --admission-dir string  private instance directory (opt-in split adapter/router)

See components/e2b-shim/README.md for configuration.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.LookupEnv)
	stop()
	os.Exit(code)
}

// run executes the CLI and returns the process exit code. Errors are written
// to stderr; they come from config validation, which never echoes values.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(stdout, usage)
		return exitOK
	case "version":
		version.EchoVersion("OpenSandbox E2B Shim")
		return exitOK
	case "adapter", "router", "serve":
		return serve(ctx, args[0], args[1:], stdout, stderr, lookupEnv)
	default:
		_, _ = fmt.Fprint(stderr, "e2b-shim: unknown command\n\n", usage)
		return exitUsage
	}
}

func serve(ctx context.Context, role string, args []string, stdout, stderr io.Writer, lookupEnv func(string) (string, bool)) int {
	fs := flag.NewFlagSet(role, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "JSON configuration file")
	listen := fs.String("listen", "", "listen address")
	var admissionDir string
	if role == "adapter" || role == "router" {
		fs.StringVar(&admissionDir, "admission-dir", "", "private split instance directory")
	}
	var routerListen string
	if role == "serve" {
		fs.StringVar(&routerListen, "router-listen", "", "data listen address")
	}
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, usage)
			return exitOK
		}
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "e2b-shim %s: unexpected arguments\n", role)
		return exitUsage
	}

	if role == "serve" && routerListen == "" {
		_, _ = io.WriteString(stderr, "e2b-shim serve: --router-listen is required\n")
		return exitUsage
	}
	src := config.Source{LookupEnv: lookupEnv}
	configSet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			configSet = true
			src.Path = *configPath
		case "listen":
			src.Listen = listen
		}
	})
	emptyIPC := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "admission-dir" && admissionDir == "" {
			emptyIPC = true
		}
	})
	if emptyIPC {
		_, _ = fmt.Fprintln(stderr, "e2b-shim: --admission-dir must not be empty")
		return exitUsage
	}
	if configSet && src.Path == "" {
		_, _ = fmt.Fprintf(stderr, "e2b-shim %s: --config must not be empty\n", role)
		return exitUsage
	}
	cfg, err := config.Load(src)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "e2b-shim %s: invalid configuration:\n%v\n", role, err)
		return exitError
	}

	if role == "serve" {
		dataCfg := *cfg
		dataCfg.Listen = routerListen
		if err := dataCfg.Validate(); err != nil {
			_, _ = fmt.Fprintln(stderr, "e2b-shim serve: invalid router listen configuration")
			return exitError
		}
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	handler := service.NewHandler()
	nativeClient, err := native.NewClient(native.ClientConfig{
		BaseURL: cfg.NativeAPIURL,
		APIKey:  cfg.NativeAPIKey,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "e2b-shim %s: invalid native client configuration:\n%v\n", role, err)
		return exitError
	}
	var routerHandler *router.Handler
	var ipcServer *admissionipc.Server
	var ipcClient *admissionipc.Client
	if admissionDir != "" && role == "adapter" {
		ipcClient, err = admissionipc.NewClient(ctx, admissionDir, admissionipc.Scope(cfg))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "e2b-shim adapter: admission IPC unavailable")
			return exitError
		}
	}
	if role == "router" || role == "serve" {
		routerHandler, err = router.New(router.Options{Config: cfg, Native: nativeClient, Logger: logger, RequireOpen: role == "serve" || admissionDir != ""})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "e2b-shim %s: invalid router configuration:\n%v\n", role, err)
			return exitError
		}
		handler = routerHandler
		if admissionDir != "" {
			ipcServer, err = admissionipc.Listen(admissionDir, admissionipc.Scope(cfg), routerHandler)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "e2b-shim router: admission IPC unavailable")
				return exitError
			}
			defer ipcServer.Close()
		}
	}
	if role == "adapter" || role == "serve" {
		var admission adapter.AdmissionController = adapter.NewMemoryAdmissionController()
		if role == "serve" {
			admission = routerHandler
		} else if ipcClient != nil {
			admission = ipcClient
		}
		adapterHandler, err := adapter.New(adapter.Options{
			Config:      cfg,
			Native:      nativeClient,
			Initializer: envdinit.New(nil),
			Admission:   admission,
			Logger:      logger,
		})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "e2b-shim %s: invalid adapter configuration:\n%v\n", role, err)
			return exitError
		}
		handler = service.NewHandlerWithExtra(adapterHandler.Mount)
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		// Report the cause (for example "bind: address already in use")
		// without the address that net.OpError would include.
		cause := ""
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Err != nil {
			cause = ": " + opErr.Err.Error()
		}
		_, _ = fmt.Fprintf(stderr, "e2b-shim %s: listen failed%s\n", role, cause)
		return exitError
	}
	defer ln.Close()
	if role == "serve" {
		dataLn, listenErr := net.Listen("tcp", routerListen)
		if listenErr != nil {
			_, _ = fmt.Fprintln(stderr, "e2b-shim serve: router listen failed")
			return exitError
		}
		defer dataLn.Close()
		logger.Info("listening", "role", "adapter", "addr", ln.Addr().String(), "health_path", config.HealthPath)
		logger.Info("listening", "role", "router", "addr", dataLn.Addr().String(), "health_path", config.HealthPath)
		err = service.ServeCoLocated(ctx, ln, dataLn, handler, routerHandler, service.ShutdownTimeout)
	} else if ipcServer != nil {
		logger.Info("listening", "role", role, "addr", ln.Addr().String(), "health_path", config.HealthPath)
		err = serveSplitRouter(ctx, ln, routerHandler, ipcServer)
	} else {
		logger.Info("listening", "role", role, "addr", ln.Addr().String(), "health_path", config.HealthPath)
		serveHTTP := service.Serve
		if role == "router" {
			serveHTTP = service.ServeRouter
		}
		err = serveHTTP(ctx, ln, handler, service.ShutdownTimeout)
		if routerHandler != nil {
			err = errors.Join(err, routerHandler.Shutdown(context.Background()))
		}
	}
	if err != nil {
		logger.Error("server stopped with error", "role", role, "error", err.Error())
		return exitError
	}
	logger.Info("stopped", "role", role)
	return exitOK
}

// A failed private control listener makes the data owner unavailable too.
func serveSplitRouter(ctx context.Context, ln net.Listener, h *router.Handler, ipc *admissionipc.Server) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- service.ServeRouter(ctx, ln, h, service.ShutdownTimeout) }()
	go func() { results <- ipc.Serve(ctx) }()
	var first error
	count := 0
	select {
	case first = <-results:
		count++
	case <-ctx.Done():
	}
	cancel()
	err := errors.Join(first, h.Shutdown(context.Background()))
	for count < 2 {
		err = errors.Join(err, <-results)
		count++
	}
	return err
}
