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
	"net/http"
	"testing"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
)

func TestServingInitEvidenceSharesBoundedAdmissionLifecycle(t *testing.T) {
	f := setup(t, http.HandlerFunc(okHandler), 0)
	managed(t, f)
	s, err := f.client.GetSandbox(context.Background(), f.id)
	if err != nil {
		t.Fatal(err)
	}
	rec := admissionRecord(f)
	rec.NativeIdentity = &adapter.EnvdIdentity{Namespace: "ns", UID: "uid", Generation: 7, CreatedAt: s.CreatedAt, ExpiresAt: *s.ExpiresAt, AdapterID: f.cfg.AdapterID, HMACKeyVersion: f.cfg.HMACKeyVersion}
	if err := f.h.Open(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	rec.NativeIdentity.UID = "caller-mutated"
	evidence, err := f.h.EnvdEvidence(context.Background(), f.id)
	if err != nil || evidence.EnvdVersion != "0.8.0" || evidence.NativeIdentity.UID != "uid" {
		t.Fatal("trusted record was not preserved")
	}
	evidence.NativeIdentity.UID = "reader-mutated"
	again, _ := f.h.EnvdEvidence(context.Background(), f.id)
	if again.NativeIdentity.UID != "uid" {
		t.Fatal("evidence aliases reader")
	}
	if len(f.h.admissions) != 1 {
		t.Fatal("separate evidence table/entry allocation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.h.CloseAndDrain(ctx, f.id); err == nil {
		t.Fatal("expected failed close confirmation")
	}
	if _, err := f.h.EnvdEvidence(context.Background(), f.id); err == nil {
		t.Fatal("failed close kept usable measurement")
	}
	fence := native.ExpirationFence{PauseFence: native.PauseFence{Namespace: "ns", UID: "uid", Generation: 7}, ExpectedExpiresAt: *s.ExpiresAt, ExpiresAt: s.ExpiresAt.Add(60_000_000_000)}
	if err := f.h.RetainEnvdEvidence(context.Background(), f.id, fence, nil); err == nil {
		t.Fatal("closed entry re-created")
	}
	if len(f.h.admissions) != 0 {
		t.Fatal("closed evidence accumulated")
	}
	managed(t, f)
	if _, err := f.h.EnvdEvidence(context.Background(), f.id); err == nil {
		t.Fatal("new process adopted unknown measurement")
	}
}
