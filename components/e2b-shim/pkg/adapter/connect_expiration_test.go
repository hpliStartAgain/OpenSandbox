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
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

type extendingNative struct {
	*connectNative
	extensions atomic.Int32
	fence      native.ExpirationFence
	extend     func(context.Context, native.ExpirationFence) (*native.ExpirationReceipt, error)
}

func (n *extendingNative) ExtendExpirationFenced(ctx context.Context, id string, f native.ExpirationFence) (*native.ExpirationReceipt, error) {
	n.extensions.Add(1)
	n.fence = f
	if n.extend != nil {
		return n.extend(ctx, f)
	}
	expiry := f.ExpiresAt
	n.sandbox.ExpiresAt = &expiry
	n.observation.ExpiresAt = &expiry
	n.observation.Generation++
	return &native.ExpirationReceipt{PauseReceipt: native.PauseReceipt{Protocol: native.ExpirationProtocol, SandboxID: id, Namespace: f.Namespace, UID: f.UID, PreGeneration: f.Generation, Generation: f.Generation + 1},
		State: native.StateRunning, PreviousExpiresAt: f.ExpectedExpiresAt, ExpiresAt: expiry}, nil
}
func newExtendingFixture(t *testing.T, modify func(*connectFixture, *extendingNative)) (*connectFixture, *extendingNative, time.Time) {
	t.Helper()
	f := newConnectFixture(t, true, nil)
	expiry := time.Now().Add(20 * time.Second)
	f.n.sandbox.ExpiresAt = &expiry
	f.n.observation.ExpiresAt = &expiry
	n := &extendingNative{connectNative: f.n}
	if modify != nil {
		modify(f, n)
	}
	// Bind the customized fresh-init fixture, retaining closed/unknown cases.
	if open, _ := f.a.IsOpen(context.Background(), "sbx-1"); open {
		_ = f.a.MemoryAdmissionController.Open(context.Background(), trustedConnectRecord(f))
	}
	cfg := newHarness(t, harnessOpts{}).cfg
	start := time.Now()
	h, err := adapter.New(adapter.Options{Config: cfg, Native: n, Initializer: f.p, Admission: f.a, NativePrototype: true,
		Clock: func() time.Time { return start }, ReadinessTimeout: 100 * time.Millisecond, ReadinessPollInterval: time.Millisecond, CleanupTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	return f, n, start
}
func TestConnectConditionalExpirationHTTPRegression(t *testing.T) {
	f, n, start := newExtendingFixture(t, nil)
	old := *f.n.sandbox.ExpiresAt
	checkConnect(t, f, connectCall(f, `{}`), 200)
	if n.extensions.Load() != 1 || n.fence.Generation != 7 || n.fence.UID != "uid" || !n.fence.ExpectedExpiresAt.Equal(old) || !n.fence.ExpiresAt.Equal(start.Add(300*time.Second).UTC().Truncate(time.Second)) {
		t.Fatal("extension not bound to original fixed preimage/deadline")
	}
	if n.observation.Generation != 8 || !n.observation.ExpiresAt.Equal(n.fence.ExpiresAt) || n.mutations.Load() != 0 || f.p.calls.Load() != 2 || n.observes.Load() != 4 {
		t.Fatal("missing post-CAS observations or token/route reprobe")
	}
	if f.a.opens.Load() != 0 {
		t.Fatal("extension reopened admission")
	}
}
func TestConnectExpirationNotNeededOrPausedNeverSubmits(t *testing.T) {
	for _, mode := range []string{"longer administrator TTL", "paused", "closed", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			want := 503
			f, n, _ := newExtendingFixture(t, func(f *connectFixture, n *extendingNative) {
				switch mode {
				case "longer administrator TTL":
					v := time.Now().Add(time.Hour)
					n.sandbox.ExpiresAt = &v
					n.observation.ExpiresAt = &v
					want = 200
				case "paused":
					n.sandbox.Status.State = native.StatePaused
					n.observation.State = native.StatePaused
					n.observation.DesiredState = "Paused"
				case "closed":
					_ = f.a.CloseAndDrain(context.Background(), "sbx-1")
				case "unknown":
					f.a.MemoryAdmissionController = adapter.NewMemoryAdmissionController()
				}
			})
			checkConnect(t, f, connectCall(f, `{}`), want)
			if n.extensions.Load() != 0 || f.a.opens.Load() != 0 {
				t.Fatal("unsupported/closed path mutated or opened")
			}
		})
	}
}
func TestConnectExpirationBadOrLostReceiptReconcilesWithoutReplay(t *testing.T) {
	for _, mode := range []string{"lost after execution", "not executed", "precondition", "nil receipt", "wrong uid", "wrong generation", "wrong target", "wrong old", "wrong protocol", "wrong state", "checkpoint"} {
		t.Run(mode, func(t *testing.T) {
			f, n, _ := newExtendingFixture(t, nil)
			n.extend = func(ctx context.Context, fence native.ExpirationFence) (*native.ExpirationReceipt, error) {
				if mode == "not executed" || mode == "precondition" {
					return nil, &native.CallError{Outcome: native.OutcomeDefiniteFailure, HTTPStatus: 412}
				}
				expiry := fence.ExpiresAt
				n.sandbox.ExpiresAt = &expiry
				n.observation.ExpiresAt = &expiry
				n.observation.Generation++
				if mode == "lost after execution" {
					return nil, errors.New("lost receipt")
				}
				if mode == "nil receipt" {
					return nil, nil
				}
				r := &native.ExpirationReceipt{PauseReceipt: native.PauseReceipt{Protocol: native.ExpirationProtocol, SandboxID: "sbx-1", Namespace: fence.Namespace, UID: fence.UID, PreGeneration: fence.Generation, Generation: fence.Generation + 1}, State: native.StateRunning, PreviousExpiresAt: fence.ExpectedExpiresAt, ExpiresAt: expiry}
				switch mode {
				case "wrong uid":
					r.UID = "other"
				case "wrong generation":
					r.Generation++
				case "wrong target":
					r.ExpiresAt = r.ExpiresAt.Add(time.Second)
				case "wrong old":
					r.PreviousExpiresAt = r.PreviousExpiresAt.Add(time.Nanosecond)
				case "wrong protocol":
					r.Protocol = native.LifecycleProtocol
				case "wrong state":
					r.State = native.StatePaused
				case "checkpoint":
					v := "unexpected"
					r.CheckpointIdentity = &v
				}
				return r, nil
			}
			checkConnect(t, f, connectCall(f, `{}`), 503)
			if n.extensions.Load() != 1 || n.observes.Load() != 3 || f.a.opens.Load() != 0 {
				t.Fatal("uncertain receipt did not reconcile exactly once")
			}
			open, _ := f.a.IsOpen(context.Background(), "sbx-1")
			if open {
				t.Fatal("partial/unknown result left admission open")
			}
			// Explicit later requests do not replay the old mutation or clear denial.
			checkConnect(t, f, connectCall(f, `{}`), 503)
			if n.extensions.Load() != 1 {
				t.Fatal("later request replayed mutation")
			}
		})
	}
}
func TestConnectExpirationPostMutationChangeStaysClosed(t *testing.T) {
	for _, mode := range []string{"generation", "longer admin deadline", "paused", "expired", "uid", "close", "route", "auth"} {
		t.Run(mode, func(t *testing.T) {
			f, n, _ := newExtendingFixture(t, nil)
			n.observe = func(i int) (*native.PauseObservation, error) {
				o := *n.observation
				if i == 3 {
					switch mode {
					case "generation":
						o.Generation++
					case "longer admin deadline":
						v := o.ExpiresAt.Add(time.Hour)
						o.ExpiresAt = &v
					case "paused":
						o.State = native.StatePaused
					case "expired":
						v := time.Now().Add(-time.Second)
						o.ExpiresAt = &v
					case "uid":
						o.UID = "replacement"
					case "close":
						_ = f.a.CloseAndDrain(context.Background(), "sbx-1")
					}
				}
				return &o, nil
			}
			if mode == "route" {
				n.endpoint = func(i int) (*native.Endpoint, error) {
					if i >= 2 {
						return nil, errors.New("route refresh failed")
					}
					return &native.Endpoint{URL: "http://127.0.0.1:49983"}, nil
				}
			}
			if mode == "auth" {
				f.p.fn = func(_ context.Context, r adapter.EnvdInitRequest) (*adapter.EnvdInitResult, error) {
					if f.p.calls.Load() > 1 {
						return nil, errors.New("lost original token")
					}
					return &adapter.EnvdInitResult{EnvdVersion: r.ExpectedEnvdVersion}, nil
				}
			}
			checkConnect(t, f, connectCall(f, `{}`), 503)
			if n.extensions.Load() != 1 || f.a.opens.Load() != 0 {
				t.Fatal("partial result replayed/opened")
			}
			open, _ := f.a.IsOpen(context.Background(), "sbx-1")
			if open {
				t.Fatal("failed postcondition left admission open")
			}
		})
	}
}
func TestConnectExpirationContextDeadlineDoesNotReplay(t *testing.T) {
	f, n, _ := newExtendingFixture(t, nil)
	n.extend = func(ctx context.Context, _ native.ExpirationFence) (*native.ExpirationReceipt, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	w := connectCall(f, `{}`)
	checkConnect(t, f, w, 503)
	if n.extensions.Load() != 1 {
		t.Fatal("timeout replayed extension")
	}
}
