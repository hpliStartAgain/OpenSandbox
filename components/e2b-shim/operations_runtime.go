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

package main

import (
	"context"
	"errors"
	"net"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/service"
)

// The existing user supervisor remains the only admission/drain owner. This
// outer supervisor adds a read-only listener; failure/cancel stops all surfaces.
func serveWithOperations(ctx context.Context, private net.Listener, operations *service.Operations, runUser func(context.Context) error) error {
	if operations == nil {
		return runUser(ctx)
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	defer operations.Stop()
	stopReadiness := context.AfterFunc(child, operations.Stop)
	defer stopReadiness()
	results := make(chan error, 2)
	go func() { results <- runUser(child) }()
	go func() { results <- service.Serve(child, private, operations.Handler(), service.ShutdownTimeout) }()
	first := <-results
	operations.Stop()
	cancel()
	return errors.Join(first, <-results)
}
