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

package revision

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfirmSubjectH2ExactCapability(t *testing.T) {
	const good = `{"controlGeneration":"g","capability":"bound-h2-v1","subjectStreams":2,"processStreams":4}`
	for _, tc := range []struct {
		name, response string
		status         int
		want           error
	}{
		{"confirmed", good, 200, nil},
		{"legacy", "{}", 404, ErrTransportRejected},
		{"wrong generation", strings.Replace(good, `"g"`, `"old"`, 1), 200, ErrInvalidTransportResponse},
		{"different limit", strings.Replace(good, `"processStreams":4`, `"processStreams":5`, 1), 200, ErrInvalidTransportResponse},
		{"duplicate", strings.Replace(good, `"subjectStreams":2`, `"subjectStreams":2,"subjectStreams":2`, 1), 200, ErrInvalidTransportResponse},
		{"missing field", strings.Replace(good, `,"subjectStreams":2`, "", 1), 200, ErrInvalidTransportResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := startUnixHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v2/subjects/h2-capability" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+testSessionToken {
					w.WriteHeader(401)
					return
				}
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != good {
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.response)
			}))
			err := ConfirmSubjectH2(context.Background(), path, testSessionToken, "g", 2, 4)
			require.ErrorIs(t, err, tc.want)
		})
	}
}
