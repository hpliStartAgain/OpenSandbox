// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package native_test

import (
	"context"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNativeListMalformedAndBoundedResponses(t *testing.T) {
	for _, body := range []string{`{}`, `{"items":null}`, `{"items":[],"pagination":{}}`, `{"items":[],"pagination":{"page":1,"pageSize":200,"totalItems":0,"totalPages":0}}`, strings.Repeat(" ", 3<<20)} {
		t.Run("reject", func(t *testing.T) {
			hits := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.Write([]byte(body)) }))
			defer srv.Close()
			client, err := native.NewClient(native.ClientConfig{BaseURL: srv.URL + "/v1", APIKey: testAPIKey(t, "fixture-only"), ReadMaxAttempts: 3})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.ListSandboxes(context.Background(), native.ListSandboxesRequest{Page: 1, PageSize: 200})
			if err == nil || hits != 1 {
				t.Fatal("malformed list accepted or retried")
			}
		})
	}
}
