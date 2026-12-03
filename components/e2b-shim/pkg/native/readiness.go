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

package native

import (
	"context"
	"errors"
	"net/http"
)

// ReadinessProbeID is a valid, fixed lookup key, never created by the shim.
// The fsb- prefix selects the Fast Sandbox read path on composite servers.
const ReadinessProbeID = "fsb-00000000-0000-4000-8000-000000000027"

// ReadinessFailure is a finite value-free diagnostic class.
type ReadinessFailure string

func (e ReadinessFailure) Error() string { return "native readiness: " + string(e) }

const (
	ReadinessConfig    ReadinessFailure = "config"
	ReadinessAuth      ReadinessFailure = "auth"
	ReadinessTransport ReadinessFailure = "transport"
	ReadinessSchema    ReadinessFailure = "schema"
	ReadinessRedirect  ReadinessFailure = "redirect"
	ReadinessBackend   ReadinessFailure = "backend_unavailable"
)

// ReadinessClass never copies arbitrary backend errors into labels or responses.
func ReadinessClass(err error) string {
	if err == nil {
		return "ready"
	}
	var failure ReadinessFailure
	if errors.As(err, &failure) {
		switch failure {
		case ReadinessConfig, ReadinessAuth, ReadinessTransport, ReadinessSchema, ReadinessRedirect, ReadinessBackend:
			return string(failure)
		}
	}
	return string(ReadinessBackend)
}

// CheckReadiness makes one authenticated, non-retried application read using
// the normal native client, timeout, redirect policy and bounded body reader.
// A native resource-not-found response proves the get route is reachable;
// a generic proxy/path 404, auth error, redirect or malformed body does not.
func (c *Client) CheckReadiness(ctx context.Context) error {
	const op = "readiness"
	if err := c.checkInitialized(op); err != nil {
		return ReadinessConfig
	}
	resp, err := c.sendRequest(ctx, http.MethodGet, "/sandboxes/"+ReadinessProbeID, nil)
	if err != nil {
		return ReadinessTransport
	}
	if resp.statusCode == 401 || resp.statusCode == 403 {
		return ReadinessAuth
	}
	if resp.statusCode >= 300 && resp.statusCode < 400 {
		return ReadinessRedirect
	}
	if resp.statusCode >= 500 {
		return ReadinessBackend
	}
	if resp.bodyErr != nil {
		return ReadinessTransport
	}
	if resp.tooLarge {
		return ReadinessSchema
	}
	if resp.statusCode == http.StatusOK {
		sbx, err := decodeWireSandbox(op, resp)
		if err == nil && sbx.ID == ReadinessProbeID {
			return nil
		}
	}
	if resp.statusCode == http.StatusNotFound {
		var body wireErrorResponse
		if decodeWireJSON(op, resp, &body) == nil && body.Code == "FSB::SANDBOX_NOT_FOUND" {
			return nil
		}
	}
	return ReadinessSchema
}
