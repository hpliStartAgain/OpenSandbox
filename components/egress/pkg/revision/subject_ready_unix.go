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

package revision

import (
	"context"
	"encoding/json"
	"net/http"
)

// CheckFreshSubjectSession authenticates a new child without allocating a
// lifecycle sequence or inventing a probe subject. Call only before publication.
func CheckFreshSubjectSession(ctx context.Context, socketPath, token, control string) error {
	if !validSubjectString(control, 128) {
		return ErrInvalidTransport
	}
	ipc, err := newSubjectIPCClient(socketPath, token)
	if err != nil {
		return err
	}
	defer ipc.client.CloseIdleConnections()
	body, _ := json.Marshal(struct {
		Control string `json:"controlGeneration"`
	}{control})
	status, data, err := ipc.post(ctx, "/v2/subjects/lifecycle-status", body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return ErrTransportRejected
	}
	record, err := decodeLifecycleRecord(data, "lastSequence", true)
	if err != nil {
		return err
	}
	if record.LifecycleSequence != 0 {
		return ErrIndeterminate
	}
	return nil
}

// ConfirmSubjectH2 enables the private candidate on a fresh authenticated child.
// A legacy receiver, a stale control generation, or different limits reject startup.
func ConfirmSubjectH2(ctx context.Context, socketPath, token, control string, subjectStreams, processStreams int) error {
	type capability struct {
		Control  string `json:"controlGeneration"`
		Protocol string `json:"capability"`
		Subject  int    `json:"subjectStreams"`
		Process  int    `json:"processStreams"`
	}
	if !validSubjectString(control, 128) || subjectStreams < 1 || subjectStreams > 1<<20 ||
		processStreams < 1 || processStreams > 1<<20 {
		return ErrInvalidTransport
	}
	ipc, err := newSubjectIPCClient(socketPath, token)
	if err != nil {
		return err
	}
	defer ipc.client.CloseIdleConnections()
	want := capability{control, "bound-h2-v1", subjectStreams, processStreams}
	body, _ := json.Marshal(want)
	status, data, err := ipc.post(ctx, "/v2/subjects/h2-capability", body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return ErrTransportRejected
	}
	var receipt capability
	err = decodeStrictObject(data, map[string]func(*json.Decoder) error{
		"controlGeneration": func(d *json.Decoder) error { return d.Decode(&receipt.Control) },
		"capability":        func(d *json.Decoder) error { return d.Decode(&receipt.Protocol) },
		"subjectStreams":    func(d *json.Decoder) error { return d.Decode(&receipt.Subject) },
		"processStreams":    func(d *json.Decoder) error { return d.Decode(&receipt.Process) },
	})
	if err != nil || receipt != want {
		return ErrInvalidTransportResponse
	}
	return nil
}
