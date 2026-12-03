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

package rules_test

import (
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
	"testing"
)

func TestValidateManualPause(t *testing.T) {
	for _, s := range []string{`{}`, `{"memory":true}`} {
		if err := rules.ValidatePauseRequest([]byte(s)); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	for _, s := range []string{``, `null`, `[]`, `true`, `{"memory":false}`, `{"memory":null}`, `{"memory":1}`, `{"memory":"true"}`, `{"memory":true,"memory":true}`, `{"memory":true,"x":1}`, `{} {}`, `{"memory":tru}`} {
		if err := rules.ValidatePauseRequest([]byte(s)); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}
