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

package config_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
)

func TestOperationsSecretReference(t *testing.T) {
	env := envWith(map[string]string{"E2B_SHIM_OPERATIONS_API_KEY": "fake-read-only-key"})
	base := writeConfig(t, validFile)
	cfg := mustLoad(t, config.Source{Path: base}, env)
	if !cfg.OperationsAPIKey.Equal("fake-read-only-key") {
		t.Fatal("operations env ref")
	}
	file := filepath.Join(t.TempDir(), "operations-key")
	if err := os.WriteFile(file, []byte("fake-file-operations-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	delete(env, "E2B_SHIM_OPERATIONS_API_KEY")
	raw := strings.TrimSuffix(strings.TrimSpace(validFile), "}") + fmt.Sprintf(",\n\"operations_api_key\":{\"file\":%q}}", file)
	cfg = mustLoad(t, config.Source{Path: writeConfig(t, raw)}, env)
	if !cfg.OperationsAPIKey.Equal("fake-file-operations-key") {
		t.Fatal("operations file ref")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "fake-file-operations-key") || strings.Contains(fmt.Sprintf("%+v", cfg), "fake-file-operations-key") {
		t.Fatal("operations secret not redacted")
	}
	// The field is additive: disabled operations need no new secret.
	if cfg := mustLoad(t, config.Source{Path: base}, env); !cfg.OperationsAPIKey.IsZero() {
		t.Fatal("optional default")
	}
}
