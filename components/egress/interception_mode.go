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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

const (
	modeChallengeHeader     = "OpenSandbox-Mode-Challenge"
	modeAuthorizationHeader = "OpenSandbox-Mode-Authorization"
	modeProofHeader         = "OpenSandbox-Mode-Proof"
	confirmedMode           = "credential-bound"
)

func decodeModeReadbackHex(value string) []byte {
	if len(value) != sha256.Size*2 {
		return nil
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(decoded) != value {
		return nil
	}
	return decoded
}

func modeReadbackMAC(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("opensandbox/sidecar-mode/v1/" + message))
	return mac.Sum(nil)
}

func (s *policyServer) confirmedInterceptionMode() bool {
	// A slow revision mutation must not hold a management read open.
	if !s.liveRevision || !s.mu.TryLock() {
		return false
	}
	defer s.mu.Unlock()
	m := s.mitm
	if m == nil || !m.mu.TryRLock() {
		return false
	}
	defer m.mu.RUnlock()
	return !m.stopping && m.currentGen != 0 && m.running != nil && m.revisionSession != nil &&
		m.revisionOwner != nil && m.revisionOwner.server == s && m.revisionOwner.config.LiveAdmission &&
		s.mitmGate != nil && !s.mitmGate.MitmPending() && !s.revisionRecoveryRequired.Load()
}

func (s *policyServer) handleInterceptionMode(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(s.modeReadbackKey) == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	challenge := r.Header.Get(modeChallengeHeader)
	supplied := decodeModeReadbackHex(r.Header.Get(modeAuthorizationHeader))
	if decodeModeReadbackHex(challenge) == nil ||
		!hmac.Equal(supplied, modeReadbackMAC(s.modeReadbackKey, "request\n"+challenge)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !s.confirmedInterceptionMode() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	proof := modeReadbackMAC(s.modeReadbackKey, "response\n"+challenge+"\n"+confirmedMode)
	w.Header().Set(modeProofHeader, hex.EncodeToString(proof))
	writeJSON(w, http.StatusOK, map[string]string{"interceptionMode": confirmedMode})
}
