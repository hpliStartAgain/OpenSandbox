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

package adapter_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func TestConnectUsesOnlyBoundInitMeasurement(t *testing.T) {
	for _, what := range []string{"missing", "uid", "namespace", "generation", "created", "expiry", "scope", "key", "revision", "version", "uninitialized"} {
		t.Run(what, func(t *testing.T) {
			f := newConnectFixture(t, true, nil)
			rec := trustedConnectRecord(f)
			switch what {
			case "missing":
				rec.NativeIdentity = nil
			case "uid":
				rec.NativeIdentity.UID = "other"
			case "namespace":
				rec.NativeIdentity.Namespace = "other"
			case "generation":
				rec.NativeIdentity.Generation++
			case "created":
				rec.NativeIdentity.CreatedAt = rec.NativeIdentity.CreatedAt.Add(time.Second)
			case "expiry":
				rec.NativeIdentity.ExpiresAt = rec.NativeIdentity.ExpiresAt.Add(time.Second)
			case "scope":
				rec.NativeIdentity.AdapterID = "other"
			case "key":
				rec.NativeIdentity.HMACKeyVersion = "other"
			case "revision":
				rec.TemplateRevision = "other"
			case "version":
				rec.EnvdVersion = "9.9.9"
			case "uninitialized":
				rec.Initialized = false
			}
			_ = f.a.Close(context.Background(), "sbx-1")
			_ = f.a.MemoryAdmissionController.Open(context.Background(), rec)
			checkConnect(t, f, connectCall(f, `{}`), 503)
			if f.p.calls.Load() != 0 || f.a.opens.Load() != 0 {
				t.Fatal("unbound expected version was accepted")
			}
		})
	}
	f := newConnectFixture(t, true, nil)
	f.p.fn = func(context.Context, adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
		return &adapter.EnvdInitResult{EnvdVersion: "untrusted-metrics-header"}, nil
	}
	w := connectCall(f, `{}`)
	checkConnect(t, f, w, 200)
	var result map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	if result["envdVersion"] != "0.1.4" {
		t.Fatal("SDK version did not come from trusted init record")
	}
}
func TestInitEvidenceCopiesAndFollowsAdmissionLifecycle(t *testing.T) {
	f := newConnectFixture(t, true, nil)
	rec := trustedConnectRecord(f)
	_ = f.a.MemoryAdmissionController.Open(context.Background(), rec)
	rec.NativeIdentity.UID = "caller-mutation"
	observed, err := f.a.EnvdEvidence(context.Background(), "sbx-1")
	if err != nil || observed.NativeIdentity.UID != "uid" {
		t.Fatal("record aliases caller")
	}
	observed.NativeIdentity.UID = "reader-mutation"
	observed, _ = f.a.EnvdEvidence(context.Background(), "sbx-1")
	if observed.NativeIdentity.UID != "uid" {
		t.Fatal("record aliases reader")
	}
	_ = f.a.CloseAndDrain(context.Background(), "sbx-1")
	if _, err := f.a.EnvdEvidence(context.Background(), "sbx-1"); err == nil {
		t.Fatal("closed evidence retained")
	}
	fence := native.ExpirationFence{PauseFence: native.PauseFence{Namespace: "ns", UID: "uid", Generation: 7}, ExpectedExpiresAt: observed.NativeIdentity.ExpiresAt, ExpiresAt: observed.NativeIdentity.ExpiresAt.Add(time.Minute)}
	receipt := &native.ExpirationReceipt{PauseReceipt: native.PauseReceipt{Protocol: native.ExpirationProtocol, SandboxID: "sbx-1", Namespace: "ns", UID: "uid", PreGeneration: 7, Generation: 8}, State: native.StateRunning, PreviousExpiresAt: fence.ExpectedExpiresAt, ExpiresAt: fence.ExpiresAt}
	if err := f.a.RetainEnvdEvidence(context.Background(), "sbx-1", fence, receipt); err == nil {
		t.Fatal("CAS recreated closed evidence")
	}
	if _, err := f.a.EnvdEvidence(context.Background(), "sbx-1"); err == nil {
		t.Fatal("record accumulation after close")
	}
}
func TestPendingExpirationReceiptRequiresExactConvergence(t *testing.T) {
	for _, mode := range []string{"converges", "forever", "uid change", "failed"} {
		t.Run(mode, func(t *testing.T) {
			f, n, _ := newExtendingFixture(t, nil)
			n.extend = func(_ context.Context, fence native.ExpirationFence) (*native.ExpirationReceipt, error) {
				expiry := fence.ExpiresAt
				n.sandbox.ExpiresAt = &expiry
				n.observation.ExpiresAt = &expiry
				n.observation.Generation++
				return &native.ExpirationReceipt{PauseReceipt: native.PauseReceipt{Protocol: native.ExpirationProtocol, SandboxID: "sbx-1", Namespace: fence.Namespace, UID: fence.UID, PreGeneration: fence.Generation, Generation: fence.Generation + 1}, State: native.StatePending, PreviousExpiresAt: fence.ExpectedExpiresAt, ExpiresAt: expiry}, nil
			}
			n.observe = func(i int) (*native.PauseObservation, error) {
				o := *n.observation
				if i == 3 || mode == "forever" && i >= 3 {
					o.State = native.StatePending
				}
				if mode == "uid change" && i == 3 {
					o.UID = "replacement"
				}
				if mode == "failed" && i == 3 {
					o.State = native.StateFailed
				}
				return &o, nil
			}
			want := 503
			if mode == "converges" {
				want = 200
			}
			checkConnect(t, f, connectCall(f, `{}`), want)
			if n.extensions.Load() != 1 || f.a.opens.Load() != 0 {
				t.Fatal("Pending replayed or reopened")
			}
		})
	}
}
