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

package adapter

import (
	"context"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

// The native create response uses the request clock. The CR creation time
// and the authoritative UID are available on the read paths before /init.
func (h *Handler) readInitIdentity(ctx context.Context, id, revision string, s *native.Sandbox) *EnvdIdentity {
	if !h.nativePrototype || h.pauseScopeStatus(id, s, nil) != 0 || s.Status.State != native.StateRunning || s.Metadata[rules.MetaKeyRevision] != revision {
		return nil
	}
	observer, ok := h.native.(pauseObserver)
	if !ok {
		return nil
	}
	readCtx, cancel := context.WithTimeout(ctx, h.readinessTimeout)
	defer cancel()
	o, err := observer.ObservePause(readCtx, id)
	if !h.validConnectObservation(id, o, err, s) {
		return nil
	}
	return &EnvdIdentity{Namespace: o.Namespace, UID: o.UID, Generation: o.Generation, CreatedAt: s.CreatedAt, ExpiresAt: *o.ExpiresAt,
		AdapterID: h.adapterID, HMACKeyVersion: h.hmacKeyVersion}
}

func (h *Handler) confirmInitIdentity(ctx context.Context, id, revision string, before *EnvdIdentity) bool {
	s, err := h.native.GetSandbox(ctx, id)
	if err != nil {
		return false
	}
	after := h.readInitIdentity(ctx, id, revision, s)
	return after != nil && after.Namespace == before.Namespace && after.UID == before.UID && after.Generation == before.Generation &&
		after.CreatedAt.Equal(before.CreatedAt) && after.ExpiresAt.Equal(before.ExpiresAt)
}

func (h *Handler) matchesInitEvidence(rec *AdmissionRecord, o *native.PauseObservation, s *native.Sandbox, revision, expectedVersion string) bool {
	if rec == nil || !rec.Initialized || rec.NativeIdentity == nil || rec.SandboxID != s.ID || rec.TemplateRevision != revision || rec.EnvdVersion == "" || rec.EnvdVersion != expectedVersion {
		return false
	}
	f := rec.NativeIdentity
	return f.Namespace == o.Namespace && f.UID == o.UID && f.Generation == o.Generation && f.CreatedAt.Equal(s.CreatedAt) &&
		f.ExpiresAt.Equal(*o.ExpiresAt) && f.AdapterID == h.adapterID && f.HMACKeyVersion == h.hmacKeyVersion
}
