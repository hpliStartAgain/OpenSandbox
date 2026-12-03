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

package envdinit

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
)

var _ adapter.EnvdProbe = (*Initializer)(nil)

// Probe only reads the existing daemon. Authentication must succeed with the
// original token and fail without it; it never calls /init or any guest mutation.
func (i *Initializer) Probe(ctx context.Context, req adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
	if i == nil || i.client == nil || ctx == nil || req.Endpoint == nil || req.AccessToken == "" || req.ExpectedEnvdVersion == "" {
		return nil, fmt.Errorf("%w: invalid probe request", ErrDefiniteFailure)
	}
	base, err := url.Parse(req.Endpoint.URL)
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") || base.User != nil || base.Fragment != "" || base.Opaque != "" {
		return nil, fmt.Errorf("%w: invalid probe endpoint", ErrDefiniteFailure)
	}
	target := *base
	target.Path = strings.TrimRight(base.Path, "/") + "/metrics"
	if base.RawPath != "" {
		target.RawPath = strings.TrimRight(base.EscapedPath(), "/") + "/metrics"
	}
	// Headers carry privileged native scope separately from envd authentication.
	// Client selectors and API credentials are never sourced from the SDK here.
	for _, authenticated := range []bool{true, false} {
		probe, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid probe request", ErrDefiniteFailure)
		}
		for k, v := range req.Endpoint.Headers {
			if strings.EqualFold(k, "Host") {
				probe.Host = v
			} else {
				probe.Header.Set(k, v)
			}
		}
		probe.Header.Del(accessTokenHeader)
		if authenticated {
			probe.Header.Set(accessTokenHeader, req.AccessToken)
		}
		status, version, _, err := i.call(probe)
		if err != nil {
			return nil, err
		}
		if authenticated && (status != 200 || version != req.ExpectedEnvdVersion) || !authenticated && status != 401 {
			return nil, fmt.Errorf("%w: existing envd authentication not proven", ErrDefiniteFailure)
		}
	}
	return &adapter.EnvdInitResult{EnvdVersion: req.ExpectedEnvdVersion}, nil
}
