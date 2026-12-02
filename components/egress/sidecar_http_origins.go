// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/subtle"

	"github.com/alibaba/opensandbox/egress/pkg/dnsproxy"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/revision"
)

// The Go owner can grant origin attestations only against the installed
// decision and its exact child. DNS keeps a pointer to the decision chosen
// before resolving; neither callers nor DNS response fields select a revision.
type sidecarHTTPOrigins struct {
	revision  revision.Identity
	base      *effectivePolicyBase
	effective *policy.NetworkPolicy
	leases    *dnsproxy.HTTPOrigins
}

func (s *policyServer) originsForDNS() *dnsproxy.HTTPOrigins {
	if !s.mu.TryLock() {
		return nil
	}
	defer s.mu.Unlock()
	scope := s.currentHTTPOriginsLocked(0, "")
	if scope == nil {
		return nil
	}
	return scope.leases
}

func (s *policyServer) permitsHTTPOrigin(pid int, authorization string, check httpOriginCheck) bool {
	if pid <= 0 || authorization == "" || check.Subject != "" || check.Source.IsValid() || !s.mu.TryLock() {
		return false
	}
	defer s.mu.Unlock()
	scope := s.currentHTTPOriginsLocked(pid, authorization)
	return scope != nil && scope.revision == check.Revision && scope.effective.Evaluate(check.Host) == policy.ActionAllow &&
		scope.leases.AllowsAt(check.Destination, check.Host, check.AcceptedBoot)
}

func (s *policyServer) currentHTTPOriginsLocked(pid int, authorization string) *sidecarHTTPOrigins {
	m := s.revisionMitmLocked()
	if m == nil || s.revisionRecoveryRequired.Load() || s.revisionRecovery == nil || s.revisionRecovery.current == nil ||
		s.mitmGate == nil || s.mitmGate.MitmPending() || !m.mu.TryRLock() {
		return nil
	}
	defer m.mu.RUnlock()
	if m.stopping || m.running == nil || m.revisionSession == nil || m.running.Cmd == nil || m.running.Cmd.Process == nil {
		return nil
	}
	if pid != 0 {
		cfg, err := m.revisionSession.MitmproxyConfig()
		if err != nil || cfg == nil || !cfg.LiveAdmission || cfg.SessionToken == "" || m.running.Cmd.Process.Pid != pid ||
			subtle.ConstantTimeCompare([]byte(authorization), []byte("Bearer "+cfg.SessionToken)) != 1 {
			return nil
		}
	}
	session, ok := m.revisionSession.(interface {
		Coordinator() (*revision.Coordinator, error)
	})
	if !ok {
		return nil
	}
	coordinator, err := session.Coordinator()
	if err != nil || coordinator == nil {
		return nil
	}
	installed, err := coordinator.Confirmed()
	base := s.revisionRecovery.current
	if err != nil || installed == nil || installed.PolicyEpoch != base.epoch {
		return nil
	}
	if s.httpOrigins == nil || s.httpOrigins.revision != *installed || s.httpOrigins.base != base {
		if s.httpOrigins != nil {
			s.httpOrigins.leases.Revoke()
		}
		inputs := base.inputs
		allow := append(append([]policy.EgressRule(nil), inputs.alwaysAllow...), inputs.telemetryAllow...)
		s.httpOrigins = &sidecarHTTPOrigins{revision: *installed, base: base, effective: policy.MergeAlwaysOverlay(inputs.user, inputs.alwaysDeny, allow), leases: dnsproxy.NewHTTPOrigins()}
	}
	return s.httpOrigins
}
