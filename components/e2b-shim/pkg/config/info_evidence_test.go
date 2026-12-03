// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package config_test

import (
	"encoding/json"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"strings"
	"testing"
)

func signerFile(t *testing.T) string {
	t.Helper()
	var full map[string]any
	if json.Unmarshal([]byte(validFile), &full) != nil {
		t.Fatal("bad fixture")
	}
	minimal := map[string]any{}
	for _, key := range []string{"native_api_url", "adapter_id", "hmac_key_version", "templates"} {
		minimal[key] = full[key]
	}
	minimal["info_profile_path"] = "/retained/profile.json"
	minimal["info_evidence_key_version"] = "proof-v2"
	minimal["info_evidence_key"] = map[string]string{"env": "SYNTHETIC_EVIDENCE_ONLY"}
	b, _ := json.Marshal(minimal)
	return string(b)
}
func TestInfoSignerDoesNotReadControlOrTokenCredentials(t *testing.T) {
	calls := []string{}
	lookup := func(k string) (string, bool) {
		calls = append(calls, k)
		if k == "SYNTHETIC_EVIDENCE_ONLY" {
			return "synthetic-dedicated-evidence-key-only", true
		}
		return "", false
	}
	cfg, err := config.LoadInfoSigner(config.Source{Path: writeConfig(t, signerFile(t)), LookupEnv: lookup})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.NativeAPIKey.IsZero() || !cfg.AdapterAPIKey.IsZero() || !cfg.HMACKey.IsZero() {
		t.Fatal("loaded a control/token credential")
	}
	for _, key := range calls {
		if key != "SYNTHETIC_EVIDENCE_ONLY" && !strings.HasPrefix(key, "E2B_SHIM_INFO_EVIDENCE_KEY") {
			t.Fatalf("unexpected credential lookup %s", key)
		}
	}
	for _, field := range []string{"native_api_key", "adapter_api_key", "hmac_key"} {
		s := strings.TrimSuffix(signerFile(t), "}") + `,"` + field + `":{"file":"/must-not-read"}}`
		if _, err := config.LoadInfoSigner(config.Source{Path: writeConfig(t, s), LookupEnv: lookup}); err == nil {
			t.Fatal("accepted control-key config")
		}
	}
}
func TestInfoRuntimeEvidenceKeyMustBeDedicated(t *testing.T) {
	file := strings.Replace(validFile, `"listen":`, `"info_profile_path":"/retained/profile.json","info_evidence_key_version":"proof-v2","listen":`, 1)
	for _, value := range []string{"", fakeHMACKey, fakeNativeKey, fakeAdapterKey, "short"} {
		env := secretEnv()
		env["E2B_SHIM_INFO_EVIDENCE_KEY"] = value
		if _, err := config.Load(config.Source{Path: writeConfig(t, file), LookupEnv: lookup(env)}); err == nil {
			t.Fatal("accepted missing/reused/short evidence key")
		}
	}
	env := secretEnv()
	env["E2B_SHIM_INFO_EVIDENCE_KEY"] = "synthetic-dedicated-evidence-key-only"
	if _, err := config.Load(config.Source{Path: writeConfig(t, file), LookupEnv: lookup(env)}); err != nil {
		t.Fatal(err)
	}
}
