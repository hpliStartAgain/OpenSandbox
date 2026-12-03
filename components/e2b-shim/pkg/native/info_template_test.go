// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package native_test

import (
	"context"
	"encoding/json"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInfoTemplateUsesExistingAuthenticatedReadContract(t *testing.T) {
	body := `{"templateId":"tpl-native","image":"registry.invalid/source@sha256:abc","format":"native","createdAt":"2026-01-01T00:00:00Z","status":{"phase":"Succeeded","manifestRef":"s3://fixture/manifest.json"}}`
	for _, field := range []string{"valid", "templateId", "image", "format", "createdAt", "status", "null"} {
		t.Run(field, func(t *testing.T) {
			payload := body
			var data map[string]any
			_ = json.Unmarshal([]byte(payload), &data)
			if field == "null" {
				payload = "null"
			} else if field != "valid" {
				delete(data, field)
				b, _ := json.Marshal(data)
				payload = string(b)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/templates/tpl-native" || r.URL.RawQuery != "" || r.Header.Get("OPEN-SANDBOX-API-KEY") != "fixture-native-key" {
					t.Error("wrong authenticated request")
				}
				_, _ = w.Write([]byte(payload))
			}))
			defer srv.Close()
			env := map[string]string{"E2B_SHIM_NATIVE_API_URL": srv.URL + "/v1", "E2B_SHIM_ADAPTER_ID": "fixture", "E2B_SHIM_HMAC_KEY_VERSION": "v1", "E2B_SHIM_TIMEOUT_MAX_SECONDS": "3600", "E2B_SHIM_ADAPTER_API_KEY": "fixture-adapter-key", "E2B_SHIM_NATIVE_API_KEY": "fixture-native-key", "E2B_SHIM_HMAC_KEY": strings.Repeat("x", 32)}
			cfg, err := config.Load(config.Source{LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
			if err != nil {
				t.Fatal(err)
			}
			client, err := native.NewClient(native.ClientConfig{BaseURL: cfg.NativeAPIURL, APIKey: cfg.NativeAPIKey, ReadMaxAttempts: 1})
			if err != nil {
				t.Fatal(err)
			}
			actual, err := client.GetInfoTemplate(context.Background(), "tpl-native")
			if field == "valid" {
				if err != nil || actual.TemplateID != "tpl-native" {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("accepted missing identity")
			}
		})
	}
}
