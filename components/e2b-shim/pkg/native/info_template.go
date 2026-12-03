// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package native

import (
	"context"
	"time"
)

// InfoTemplate is the identity actually exposed by the existing template GET.
// UID/generation and measured resources are deliberately not invented here.
type InfoTemplate struct {
	TemplateID string    `json:"templateId"`
	Image      string    `json:"image"`
	Format     string    `json:"format"`
	CreatedAt  time.Time `json:"createdAt"`
	Status     struct {
		Phase       string `json:"phase"`
		ManifestRef string `json:"manifestRef"`
	} `json:"status"`
}

// GetInfoTemplate uses the same API scope/credential and read policy as GET
// sandbox, not a Kubernetes read or a new management/authentication surface.
func (c *Client) GetInfoTemplate(ctx context.Context, id string) (*InfoTemplate, error) {
	const op = "get_info_template"
	escaped, err := c.prepareSandboxOp(op, id)
	if err != nil {
		return nil, err
	}
	response, err := c.doReadWithRetry(ctx, op, "/templates/"+escaped)
	if err != nil {
		return nil, err
	}
	var t InfoTemplate
	if err := decodeWireJSON(op, response, &t); err != nil {
		return nil, err
	}
	if t.TemplateID != id || t.Image == "" || t.CreatedAt.IsZero() || t.Status.ManifestRef == "" || t.Status.Phase != "Succeeded" || (t.Format != "native" && t.Format != "overlaybd") {
		return nil, ambiguousBodyError(op, response, "native: incomplete template identity")
	}
	return &t, nil
}
