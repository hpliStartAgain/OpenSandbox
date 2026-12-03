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
	"net/http"
	"time"
)

const ExpirationProtocol = "e2b-lifecycle-v2"

// ExpirationFence binds a Running-only extension to an observed native preimage.
// It is a private prototype capability, not an expansion of Lifecycle.
type ExpirationFence struct {
	PauseFence
	ExpectedExpiresAt time.Time `json:"expectedExpiresAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
}
type ExpirationReceipt struct {
	PauseReceipt
	State              State     `json:"state"`
	PreviousExpiresAt  time.Time `json:"previousExpiresAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
	CheckpointIdentity *string   `json:"checkpointIdentity"`
}

// ExtendExpirationFenced sends one conditional extension. A missing/invalid/lost
// receipt is ambiguous and must not be replayed, even if a later read sees the
// target deadline. Paused resources cannot be submitted by this capability.
func (c *Client) ExtendExpirationFenced(ctx context.Context, id string, f ExpirationFence) (*ExpirationReceipt, error) {
	const op = "extend_expiration_fenced"
	escaped, err := c.prepareSandboxOp(op, id)
	if err != nil {
		return nil, err
	}
	if !validFence(f.Namespace, f.UID, f.Generation) || f.ExpectedExpiresAt.IsZero() ||
		!f.ExpectedExpiresAt.After(time.Now()) || !f.ExpiresAt.After(f.ExpectedExpiresAt) || f.ExpiresAt.Nanosecond() != 0 {
		return nil, invalidArgError(op, "invalid expiration fence")
	}
	f.ExpectedExpiresAt = f.ExpectedExpiresAt.UTC()
	f.ExpiresAt = f.ExpiresAt.UTC()
	body := struct {
		ExpirationFence
		State State `json:"state"`
	}{ExpirationFence: f, State: StateRunning}
	resp, err := c.doMutation(ctx, op, http.MethodPost, "/internal/e2b/sandboxes/"+escaped+"/expiration", http.StatusOK, body)
	if err != nil {
		return nil, err
	}
	var receipt ExpirationReceipt
	if err := decodePrototypeJSON(op, resp, &receipt, []string{"protocol", "sandboxId", "namespace", "uid", "preGeneration", "generation", "state", "previousExpiresAt", "expiresAt", "checkpointIdentity"}); err != nil {
		return nil, err
	}
	if receipt.Protocol != ExpirationProtocol || receipt.SandboxID != id || receipt.Namespace != f.Namespace || receipt.UID != f.UID ||
		receipt.PreGeneration != f.Generation || receipt.Generation <= f.Generation || receipt.Generation != f.Generation+1 ||
		(receipt.State != StateRunning && receipt.State != StatePending) || !receipt.PreviousExpiresAt.Equal(f.ExpectedExpiresAt) || !receipt.ExpiresAt.Equal(f.ExpiresAt) || receipt.CheckpointIdentity != nil {
		return nil, ambiguousBodyError(op, resp, "native: unconfirmed expiration receipt")
	}
	return &receipt, nil
}
