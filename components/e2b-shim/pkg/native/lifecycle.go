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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"time"
)

// PauseSandbox submits one pause request. After acceptance, use GetSandbox
// to confirm the transition to Paused.
func (c *Client) PauseSandbox(ctx context.Context, sandboxID string) error {
	return c.submitTransition(ctx, OpPauseSandbox, sandboxID, "/pause")
}

// ResumeSandbox submits one resume request without setting a relative timeout.
// The caller must confirm Running, authentication and fresh routing separately.
func (c *Client) ResumeSandbox(ctx context.Context, sandboxID string) error {
	return c.submitTransition(ctx, OpResumeSandbox, sandboxID, "/resume")
}

func (c *Client) submitTransition(ctx context.Context, op, sandboxID, action string) error {
	id, err := c.prepareSandboxOp(op, sandboxID)
	if err != nil {
		return err
	}
	_, err = c.doMutation(ctx, op, http.MethodPost, "/sandboxes/"+id+action, http.StatusAccepted, nil)
	return err
}

// RenewExpirationResult carries the deadline the server persisted.
type RenewExpirationResult struct {
	ExpiresAt time.Time
}

// time.Parse also accepts a comma, a one-digit hour and precision beyond
// nanoseconds. Require the UTC wire format before parsing calendar fields.
var utcExpiration = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?(Z|[+]00:00)$`)

// RenewExpiration sets one absolute deadline. The caller decides whether
// shortening is permitted and must use the server's actual expiration.
func (c *Client) RenewExpiration(ctx context.Context, sandboxID string, expiresAt time.Time) (*RenewExpirationResult, error) {
	const op = OpRenewExpiration
	id, err := c.prepareSandboxOp(op, sandboxID)
	if err != nil {
		return nil, err
	}
	if !expiresAt.After(time.Now()) {
		return nil, invalidArgError(op, "expiresAt must be in the future")
	}
	resp, err := c.doMutation(ctx, op, http.MethodPost, "/sandboxes/"+id+"/renew-expiration", http.StatusOK, struct {
		ExpiresAt time.Time `json:"expiresAt"`
	}{ExpiresAt: expiresAt.UTC()})
	if err != nil {
		return nil, err
	}
	// The response schema allows exactly one expiresAt. A struct unmarshal
	// would accept duplicate keys and case-insensitive matches.
	if resp.tooLarge || !json.Valid(resp.body) {
		return nil, ambiguousBodyError(op, resp, "native: invalid expiration response")
	}
	dec := json.NewDecoder(bytes.NewReader(resp.body))
	start, _ := dec.Token()
	key, _ := dec.Token()
	var stamp string
	if start != json.Delim('{') || key != "expiresAt" || dec.Decode(&stamp) != nil || dec.More() || !utcExpiration.MatchString(stamp) {
		return nil, ambiguousBodyError(op, resp, "native: missing or invalid expiresAt")
	}
	actual, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || actual.IsZero() {
		return nil, ambiguousBodyError(op, resp, "native: missing or invalid expiresAt")
	}
	return &RenewExpirationResult{ExpiresAt: actual.UTC()}, nil
}
