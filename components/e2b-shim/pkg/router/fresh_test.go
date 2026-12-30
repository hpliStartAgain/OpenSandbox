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

package router

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

func TestLabConfirmationSeparatesNewRequestsFromStreams(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		name, want, extra := "default", http.StatusNoContent, 0
		if fresh {
			name, want, extra = "lab confirmation", http.StatusBadGateway, 1
		}
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T, h *Handler, b *fakeBackend) {
				h.confirmNewRequests = fresh
				stream := startStream(t, h, sandboxID)
				reads := b.readCount()
				b.set(func(b *fakeBackend) { delete(b.sandboxes, sandboxID) })
				if got := status(t, h, sandboxID); got != want {
					t.Fatalf("first post-delete request = %d, want %d", got, want)
				}
				if got := b.readCount() - reads; got != extra {
					t.Fatalf("extra native reads = %d, want %d", got, extra)
				}
				requireOpen(t, stream)
				time.Sleep(staleness / 2)
				synctest.Wait()
				if got := <-stream; got != staleness/2 {
					t.Fatalf("independent stream observation ended after %v", got)
				}
			})
		})
	}
}

func TestLabConfirmationRejectsChangedOrUnknownNativeState(t *testing.T) {
	changeSandbox := func(change func(*native.Sandbox)) func(*fakeBackend) {
		return func(b *fakeBackend) {
			sbx := b.sandboxes[sandboxID]
			change(&sbx)
			b.sandboxes[sandboxID] = sbx
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*fakeBackend)
		want   int
	}{
		{"ownership", changeSandbox(func(s *native.Sandbox) { s.Metadata = nil }), 502},
		{"terminated", changeSandbox(func(s *native.Sandbox) { s.Status.State = native.StateTerminated }), 502},
		{"paused", changeSandbox(func(s *native.Sandbox) { s.Status.State = native.StatePaused }), 503},
		{"expired", changeSandbox(func(s *native.Sandbox) { s.ExpiresAt = new(time.Now()) }), 502},
		{"unknown expiration", changeSandbox(func(s *native.Sandbox) { s.ExpiresAt = nil }), 503},
		{"creation identity", changeSandbox(func(s *native.Sandbox) { s.CreatedAt = s.CreatedAt.Add(time.Second) }), 503},
		{"unknown creation identity", changeSandbox(func(s *native.Sandbox) { s.CreatedAt = time.Time{} }), 503},
		{"wrong sandbox", changeSandbox(func(s *native.Sandbox) { s.ID = "sbx-2" }), 503},
		{"revision", changeSandbox(func(s *native.Sandbox) {
			s.Metadata = maps.Clone(s.Metadata)
			s.Metadata[rules.MetaKeyRevision] = "other.rev-1"
		}), 503},
		{"route", func(b *fakeBackend) { b.endpoints[sandboxID] = native.Endpoint{URL: "http://moved.test"} }, 503},
		{"route headers", func(b *fakeBackend) { b.endpoints[sandboxID].Headers["OpenSandbox-Ingress-To"] = "changed" }, 503},
		{"unknown endpoint", func(b *fakeBackend) { delete(b.endpoints, sandboxID) }, 503},
		{"backend error", func(b *fakeBackend) { b.err = errors.New("unavailable") }, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, func(t *testing.T, h *Handler, b *fakeBackend) {
				h.confirmNewRequests = true
				stream := startStream(t, h, sandboxID)
				b.set(tc.change)
				if got := status(t, h, sandboxID); got != tc.want {
					t.Fatalf("new request = %d, want %d", got, tc.want)
				}
				requireOpen(t, stream)
				if err := h.Close(t.Context(), sandboxID); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestLabConfirmationLeavesSharedObservationUnchanged(t *testing.T) {
	bubble(t, func(t *testing.T, h *Handler, b *fakeBackend) {
		h.confirmNewRequests = true
		stream := startStream(t, h, sandboxID)
		h.mu.Lock()
		before := h.admissions[sandboxID].route
		h.mu.Unlock()
		reads := b.readCount()
		time.Sleep(staleness / 8)
		if got := status(t, h, sandboxID); got != 204 {
			t.Fatalf("unchanged sandbox = %d", got)
		}
		h.mu.Lock()
		after := h.admissions[sandboxID].route
		h.mu.Unlock()
		if after != before || b.readCount()-reads != 1 {
			t.Fatal("confirmation replaced the shared observation or changed its read count")
		}
		requireOpen(t, stream)
		if err := h.Close(t.Context(), sandboxID); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLabConfirmationRejectsLateRead(t *testing.T) {
	bubble(t, func(t *testing.T, h *Handler, b *fakeBackend) {
		h.confirmNewRequests = true
		stream := startStream(t, h, sandboxID)
		b.set(func(b *fakeBackend) {
			b.hook = func(ctx context.Context, _ string) { <-ctx.Done() }
		})
		if got := status(t, h, sandboxID); got != 503 {
			t.Fatalf("late confirmation = %d", got)
		}
		if got := <-stream; got != staleness {
			t.Fatalf("confirmation changed stream observation lifetime to %v", got)
		}
	})
}

func TestCloseInterruptsPendingLabConfirmation(t *testing.T) {
	bubble(t, func(t *testing.T, h *Handler, b *fakeBackend) {
		h.confirmNewRequests = true
		stream := startStream(t, h, sandboxID)
		b.set(func(b *fakeBackend) {
			b.hook = func(ctx context.Context, _ string) { <-ctx.Done() }
		})
		pending := make(chan int, 1)
		go func() { pending <- status(t, h, sandboxID) }()
		synctest.Wait()
		if err := h.Close(t.Context(), sandboxID); err != nil {
			t.Fatal(err)
		}
		if got := <-pending; got != 502 {
			t.Fatalf("closed pending request = %d", got)
		}
		if got := <-stream; got != 0 {
			t.Fatalf("Close did not interrupt stream promptly, elapsed %v", got)
		}
	})
}
