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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInterceptionModeManagementReadback(t *testing.T) {
	// Cross-language vector, using sequential test bytes for the key and nonce.
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	const challenge = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	const authorization = "627c6c25f55003d2b602d31b77ec473f7aeb0ee2185880168a69abc6cd62e6a1"
	const proof = "c4204d184aa3c23beb325ad4a987e8a140225021bc773f296cda2d4f0f4698c0"

	s, m, _ := mutationFixture(t)
	s.liveRevision, s.mitm = true, m
	m.revisionOwner.server, m.revisionOwner.config.LiveAdmission = s, true
	check := func(method, nonce, auth string, status int) {
		t.Helper()
		r := httptest.NewRequest(method, "/credential-proxy/interception-mode", nil)
		r.Header.Set(modeChallengeHeader, nonce)
		r.Header.Set(modeAuthorizationHeader, auth)
		w := httptest.NewRecorder()
		s.handleInterceptionMode(w, r)
		require.Equal(t, status, w.Code)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		if status == http.StatusOK {
			require.JSONEq(t, `{"interceptionMode":"credential-bound"}`, w.Body.String())
			require.Equal(t, proof, w.Header().Get(modeProofHeader))
		} else {
			require.Empty(t, w.Body.String())
			require.Empty(t, w.Header().Get(modeProofHeader))
		}
	}
	check("GET", challenge, authorization, 404)
	s.modeReadbackKey = decodeModeReadbackHex(key)
	check("POST", challenge, authorization, 405)
	check("GET", "", "", 401)
	check("GET", key, authorization, 401)
	check("GET", challenge, proof, 401)
	check("GET", challenge, authorization, 200)

	s.mu.Lock()
	check("GET", challenge, authorization, 503)
	s.mu.Unlock()
	s.revisionRecoveryRequired.Store(true)
	check("GET", challenge, authorization, 503)
	s.revisionRecoveryRequired.Store(false)
	m.revisionOwner.config.LiveAdmission = false
	check("GET", challenge, authorization, 503)
	m.revisionOwner.config.LiveAdmission = true
	m.recordExit(m.currentGen)
	check("GET", challenge, authorization, 503)
}
