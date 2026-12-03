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
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type requestDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *requestDeadlineWriter) SetReadDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestPrototypeBodyBudgetCoversHandlerAndConnection(t *testing.T) {
	const budget = 2 * time.Second
	for _, op := range []string{opCreate, opPause, opConnect, opDelete} {
		t.Run(op, func(t *testing.T) {
			h := Handler{nativePrototype: true, readinessTimeout: budget, clock: time.Now}
			h.reqSeq = new(atomic.Uint64)
			h.apiKeyHash = sha256.Sum256([]byte("fixture"))
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}"))
			req.Header.Set(apiKeyHeader, "fixture")
			w := &requestDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			entered := false
			begin := time.Now()
			h.wrapAuth(op, req.Method, "", func(_ http.ResponseWriter, req *http.Request, _ time.Time, _ string) {
				entered = true
				deadline, ok := req.Context().Deadline()
				if op == opDelete {
					if ok || !w.deadline.IsZero() {
						t.Fatal("unexpected body budget for delete")
					}
					return
				}
				if !ok || !deadline.Equal(w.deadline) || deadline.Before(begin) || deadline.After(time.Now().Add(budget)) {
					t.Fatal("request and connection must share a bounded read deadline")
				}
			})(w, req)
			if !entered {
				t.Fatal("authenticated handler was skipped")
			}
		})
	}
}
