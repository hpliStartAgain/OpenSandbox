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
	"errors"
	"io"
	"net/http"
	"time"
)

const LifecycleProtocol = "e2b-lifecycle-v1"

// PauseObservation is shared by manual pause and later connect consumers. The
// opaque checkpoint identity comes only from the authenticated prototype server;
// it carries no credentials, artifact URLs, or authorization rights. Observations
// are snapshots, not locks against later administrator changes.
type PauseObservation struct {
	Protocol           string            `json:"protocol"`
	SandboxID          string            `json:"sandboxId"`
	Namespace          string            `json:"namespace"`
	UID                string            `json:"uid"`
	Generation         int64             `json:"generation"`
	ExpiresAt          *time.Time        `json:"expiresAt"`
	State              State             `json:"state"`
	DesiredState       string            `json:"desiredState"`
	Deleting           bool              `json:"deleting"`
	Released           bool              `json:"released"`
	CheckpointIdentity *string           `json:"checkpointIdentity"`
	Ownership          map[string]string `json:"ownership"`
}
type PauseFence struct {
	Namespace  string `json:"namespace"`
	UID        string `json:"uid"`
	Generation int64  `json:"generation"`
}
type PauseReceipt struct {
	Protocol      string `json:"protocol"`
	SandboxID     string `json:"sandboxId"`
	Namespace     string `json:"namespace"`
	UID           string `json:"uid"`
	PreGeneration int64  `json:"preGeneration"`
	Generation    int64  `json:"generation"`
}

// LifecyclePrototype is implemented by the real authenticated REST client.
// It does not grant FastPath/Kubernetes access or alter the public Lifecycle port.
type LifecyclePrototype interface {
	ObservePause(context.Context, string) (*PauseObservation, error)
	PauseSandboxFenced(context.Context, string, PauseFence) (*PauseReceipt, error)
}

var _ LifecyclePrototype = (*Client)(nil)

func (c *Client) ObservePause(ctx context.Context, id string) (*PauseObservation, error) {
	const op = "observe_pause"
	escaped, err := c.prepareSandboxOp(op, id)
	if err != nil {
		return nil, err
	}
	resp, err := c.doReadWithRetry(ctx, op, "/internal/e2b/sandboxes/"+escaped+"/pause-state")
	if err != nil {
		return nil, err
	}
	var o PauseObservation
	if err := decodePrototypeJSON(op, resp, &o, []string{"protocol", "sandboxId", "namespace", "uid", "generation", "expiresAt", "state", "desiredState", "deleting", "released", "checkpointIdentity", "ownership"}); err != nil {
		return nil, err
	}
	if o.Protocol != LifecycleProtocol || o.SandboxID != id || !validFence(o.Namespace, o.UID, o.Generation) || o.State == "" ||
		(o.DesiredState != "Running" && o.DesiredState != "Paused" && o.DesiredState != "Unknown") || o.Ownership == nil {
		return nil, ambiguousBodyError(op, resp, "native: invalid lifecycle observation")
	}
	o.State = ParseState(string(o.State))
	return &o, nil
}

// PauseSandboxFenced sends exactly one POST. A 200 proves conditional submission
// only. The caller must drain first, hold this receipt, and observe completion.
// Neither a lost response nor a subsequent Paused observation triggers replay.
func (c *Client) PauseSandboxFenced(ctx context.Context, id string, f PauseFence) (*PauseReceipt, error) {
	const op = "pause_sandbox_fenced"
	escaped, err := c.prepareSandboxOp(op, id)
	if err != nil {
		return nil, err
	}
	if !validFence(f.Namespace, f.UID, f.Generation) {
		return nil, invalidArgError(op, "invalid lifecycle fence")
	}
	resp, err := c.doMutation(ctx, op, http.MethodPost, "/internal/e2b/sandboxes/"+escaped+"/pause", http.StatusOK, f)
	if err != nil {
		return nil, err
	}
	var receipt PauseReceipt
	if err := decodePrototypeJSON(op, resp, &receipt, []string{"protocol", "sandboxId", "namespace", "uid", "preGeneration", "generation"}); err != nil {
		return nil, err
	}
	if receipt.Protocol != LifecycleProtocol || receipt.SandboxID != id || receipt.Namespace != f.Namespace || receipt.UID != f.UID ||
		receipt.PreGeneration != f.Generation || receipt.Generation <= f.Generation || receipt.Generation != f.Generation+1 {
		return nil, ambiguousBodyError(op, resp, "native: unconfirmed lifecycle receipt")
	}
	return &receipt, nil
}
func validFence(ns, uid string, g int64) bool {
	return ns != "" && uid != "" && !hasWhitespaceOrControl(ns) && !hasWhitespaceOrControl(uid) && g > 0
}

// Proof responses are versioned and fixed-shape. Reject omitted/null required
// scalars, unknown fields, duplicate keys (including ownership) and trailing data
// instead of allowing zero values or last-key-wins decoding to create evidence.
func decodePrototypeJSON(op string, resp *rawResponse, dst any, required []string) error {
	bad := func() error { return ambiguousBodyError(op, resp, "native: malformed lifecycle proof") }
	if resp.tooLarge {
		return bad()
	}
	dec := json.NewDecoder(bytes.NewReader(resp.body))
	if err := uniqueJSON(dec); err != nil {
		return bad()
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return bad()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(resp.body, &fields) != nil || fields == nil || len(fields) != len(required) {
		return bad()
	}
	for _, k := range required {
		v, ok := fields[k]
		if !ok {
			return bad()
		}
		if k != "expiresAt" && k != "checkpointIdentity" && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return bad()
		}
	}
	dec = json.NewDecoder(bytes.NewReader(resp.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return bad()
	}
	return nil
}
func uniqueJSON(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if d != '{' && d != '[' {
		return errors.New("unexpected JSON delimiter")
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return errors.New("duplicate JSON key")
			}
			seen[s] = true
		}
		if err := uniqueJSON(dec); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}
