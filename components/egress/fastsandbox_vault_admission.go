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

package main

import (
	"context"
	"net/http"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

// At most one active and one waiting relay write per registered subject. A
// ticket remains tied to the registration even when a fence value is reused.
type vaultWriteTicket struct {
	subj                    subject.Subject
	epoch                   *fastSandboxSubjectEpoch
	registration, authority uint64
	next                    *vaultWriteTicket
	turn                    chan struct{}
	cancelled               chan struct{}
}

func (d *fastSandboxSubjectDrain) ownsVaultWrite(t *vaultWriteTicket) bool {
	return d.current == t.epoch && t.epoch.ctx.Err() == nil && d.registrations[t.subj] == t.registration &&
		d.authorityGenerations[t.subj] == t.authority && d.vaultWriters[t.subj] == t
}

// Called under s.mu before membership or authority changes.
func (d *fastSandboxSubjectDrain) revokeVaultWrites(subj subject.Subject) {
	if active := d.vaultWriters[subj]; active != nil {
		delete(d.vaultWriters, subj)
		close(active.cancelled)
		if active.next != nil {
			close(active.next.cancelled)
		}
	}
}

func (d *fastSandboxSubjectDrain) releaseVaultWrite(t *vaultWriteTicket) {
	if t == nil {
		return
	}
	active := d.vaultWriters[t.subj]
	switch {
	case active == t:
		if t.next == nil {
			delete(d.vaultWriters, t.subj)
			return
		}
		d.vaultWriters[t.subj] = t.next
		close(t.next.turn)
		t.next = nil
	case active != nil && active.next == t:
		active.next = nil
	}
}

func (s *fastSandboxPolicyServer) admitVaultWrite(ctx context.Context, subj subject.Subject, fence subject.Fencing) (*vaultWriteTicket, int) {
	s.mu.Lock()
	d := s.subjectDrain
	if d == nil || !d.tlsAdmission || s.actionsAPIVersion == constants.ActionsAPIVersionV2 {
		s.mu.Unlock()
		return nil, 0
	}
	if current, ok := d.fences[subj]; !ok || !current.Matches(fence) || d.registrations[subj] == 0 || d.current == nil || d.current.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, http.StatusServiceUnavailable
	}
	active := d.vaultWriters[subj]
	if (active != nil && active.next != nil) || (active == nil && len(d.vaultWriters) >= fastSandboxRevisionMaxSubjects) {
		s.mu.Unlock()
		return nil, http.StatusServiceUnavailable
	}
	t := &vaultWriteTicket{
		subj: subj, epoch: d.current,
		registration: d.registrations[subj], authority: d.authorityGenerations[subj],
		turn: make(chan struct{}), cancelled: make(chan struct{}),
	}
	if active == nil {
		if d.vaultWriters == nil {
			d.vaultWriters = make(map[subject.Subject]*vaultWriteTicket)
		}
		d.vaultWriters[subj] = t
		s.mu.Unlock()
		return t, 0
	}
	active.next = t
	s.mu.Unlock()
	wait, cancel := context.WithTimeout(ctx, subjectLifecycleDeadline)
	defer cancel()
	select {
	case <-t.turn:
	case <-t.cancelled:
	case <-t.epoch.ctx.Done():
	case <-d.done:
	case <-wait.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if wait.Err() != nil || !d.ownsVaultWrite(t) {
		d.releaseVaultWrite(t)
		return nil, http.StatusServiceUnavailable
	}
	return t, 0
}

// The receiver owns reconciliation after the request stops waiting. Settle
// the active ticket and grant its successor before any HTTP response write.
func (s *fastSandboxPolicyServer) waitVaultTicket(ctx context.Context, t *vaultWriteTicket, intent fastSandboxSubjectIntent) bool {
	result := make(chan bool, 1)
	d := s.subjectDrain
	go func() {
		var ok bool
		if intent.snapshot != nil && intent.epoch == t.epoch {
			select {
			case ok = <-intent.writeACK:
			case <-t.epoch.ctx.Done():
			case <-t.cancelled:
			case <-d.done:
			}
		}
		s.mu.Lock()
		ok = ok && d.ownsVaultWrite(t) && d.snapshots[t.subj] == intent.snapshot && s.subjectSnapshotAcknowledgedLocked(t.subj, intent.fence)
		d.releaseVaultWrite(t)
		s.mu.Unlock()
		result <- ok
	}()
	wait, cancel := context.WithTimeout(ctx, subjectLifecycleDeadline)
	defer cancel()
	select {
	case ok := <-result:
		return ok
	case <-wait.Done():
		return false
	}
}
