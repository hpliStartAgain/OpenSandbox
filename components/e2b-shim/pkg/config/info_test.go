// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package config_test

import (
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"strings"
	"testing"
)

func TestInfoProfileIsOptInAndOverrideable(t *testing.T) {
	cfg := mustLoad(t, config.Source{Path: writeConfig(t, validFile)}, nil)
	if cfg.InfoProfilePath != "" {
		t.Fatal("legacy config enabled info")
	}
	file := strings.Replace(validFile, `"listen":`, `"info_profile_path":"/retained/profile.json","listen":`, 1)
	cfg = mustLoad(t, config.Source{Path: writeConfig(t, file)}, envWith(map[string]string{"E2B_SHIM_INFO_PROFILE_PATH": ""}))
	if cfg.InfoProfilePath != "" {
		t.Fatal("empty environment override did not disable info")
	}
	bad := strings.Replace(validFile, `"listen":`, `"info_profile_path":null,"listen":`, 1)
	if _, err := config.Load(config.Source{Path: writeConfig(t, bad), LookupEnv: lookup(secretEnv())}); err == nil {
		t.Fatal("accepted null profile path")
	}
}
