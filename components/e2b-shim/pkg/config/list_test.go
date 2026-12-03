// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package config_test

import (
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"strings"
	"testing"
)

func TestListReadinessPathOptIn(t *testing.T) {
	cfg := mustLoad(t, config.Source{Path: writeConfig(t, validFile)}, nil)
	if cfg.ListReadinessPath != "" {
		t.Fatal("legacy list enabled")
	}
	file := strings.Replace(validFile, `"listen":`, `"list_readiness_path":"/retained/readiness.json","listen":`, 1)
	cfg = mustLoad(t, config.Source{Path: writeConfig(t, file)}, envWith(map[string]string{"E2B_SHIM_LIST_READINESS_PATH": ""}))
	if cfg.ListReadinessPath != "" {
		t.Fatal("override did not disable")
	}
	file = strings.Replace(validFile, `"listen":`, `"list_readiness_path":null,"listen":`, 1)
	if _, err := config.Load(config.Source{Path: writeConfig(t, file), LookupEnv: lookup(secretEnv())}); err == nil {
		t.Fatal("null accepted")
	}
}
