// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package adapter

import (
	"context"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// EnvdReadiness probes an existing token without /init or guest mutation.
// It shares the E14 InfoVerifier probe; metrics does not prove envd version.
type EnvdReadiness struct{ client *http.Client }

func NewEnvdReadiness(client *http.Client) *EnvdReadiness {
	c := http.Client{Timeout: 10 * time.Second}
	if client != nil {
		c = *client
	}
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport := c.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	if t, ok := transport.(*http.Transport); ok {
		copy := t.Clone()
		copy.DisableKeepAlives = true
		c.Transport = copy
	}
	return &EnvdReadiness{client: &c}
}

func (v *EnvdReadiness) authenticated(ctx context.Context, ep *native.Endpoint, token string) bool {
	return v != nil && v.client != nil && authenticatedEnvd(v.client, ctx, ep, token)
}

func authenticatedEnvd(client *http.Client, ctx context.Context, ep *native.Endpoint, token string) bool {
	if client == nil || ctx == nil || ep == nil || token == "" {
		return false
	}
	u, err := url.Parse(ep.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/metrics"
	if u.RawPath != "" {
		u.RawPath = strings.TrimRight(u.RawPath, "/") + "/metrics"
	}
	for _, auth := range []bool{true, false} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return false
		}
		for k, val := range ep.Headers {
			if strings.EqualFold(k, "Host") {
				req.Host = val
			} else {
				req.Header.Set(k, val)
			}
		}
		req.Header.Del("X-Access-Token")
		if auth {
			req.Header.Set("X-Access-Token", token)
		}
		res, err := client.Do(req)
		if err != nil {
			return false
		}
		_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4097))
		res.Body.Close()
		want := http.StatusUnauthorized
		if auth {
			want = http.StatusOK
		}
		if err != nil || res.StatusCode != want {
			return false
		}
	}
	return true
}
