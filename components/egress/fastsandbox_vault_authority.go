// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"

	"github.com/alibaba/opensandbox/egress/pkg/actionhandler"
	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
)

// The caller holds the lifecycle and policy commit locks. A failed verification
// preserves the durable image and fences an existing registration's receiver.
func (s *fastSandboxPolicyServer) verifyVaultAuthority(subj subject.Subject, fence subject.Fencing, pol *policy.NetworkPolicy, policyDegraded bool, proof *actionhandler.SubjectAuthority) (int, error) {
	effective := s.reg.EffectiveOf(pol)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vaultPublicationBusyLocked(subj) || s.vaultRecoveryActive() {
		return http.StatusServiceUnavailable, errors.New("Vault publication unavailable")
	}
	prior, known := s.vaults[subj]
	entry := vaultEntry{store: credentialvault.NewSubjectStore(), fence: fence}
	unavailable := func() (int, error) {
		const reason = "Vault recovery evidence could not be verified"
		if known {
			prior.vaultStateUnknown = true
			prior.degraded = reason
			s.setSubjectVaultEntryLocked(subj, prior)
		}
		return http.StatusServiceUnavailable, errors.New(reason)
	}
	if s.vaultFiles == nil || policyDegraded || prior.vaultStateProtected {
		return unavailable()
	}
	marker, err := s.vaultFiles.markerFor(subj)
	if err != nil {
		return unavailable()
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		return unavailable()
	}
	fs, err := s.vaultFiles.storeFor(subj)
	if err != nil {
		return unavailable()
	}
	image, err := fs.Snapshot()
	if err != nil {
		return unavailable()
	}
	if proof.Kind == "recover-active" {
		if !image.Exists() {
			return unavailable()
		}
		data := image.Data()
		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != proof.FileSHA256 {
			return unavailable()
		}
		vf, body, err := credentialvault.DecodeVaultFile(data)
		if err != nil || vf.Version != credentialvault.VaultFileVersion || vf.Incarnation != fence.RuntimeInstanceID || vf.AttachmentID != fence.AttachmentID {
			return unavailable()
		}
		if err := entry.store.ReloadForPublication(s.ctx, vf.Revision, credentialvault.CreateRequest(body), effective); err != nil {
			return unavailable()
		}
		entry.fileMeta = vaultFileMetadata{version: vf.Version, revision: vf.Revision}
	} else {
		if image.Exists() || prior.fileMeta.revision > 0 || prior.sealed {
			return unavailable()
		}
		if prior.store != nil {
			if _, err := prior.store.Sanitized(); !errors.Is(err, credentialvault.ErrNotFound) {
				return unavailable()
			}
		}
	}
	s.setSubjectVaultEntryLocked(subj, entry)
	return 0, nil
}
