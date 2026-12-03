// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package native

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
)

// ListSandboxes is one bounded native REST request, never an offset-page walk.
// Missing pagination fields are errors, including on an empty response.
func (c *Client) ListSandboxes(ctx context.Context, req ListSandboxesRequest) (*ListSandboxesResult, error) {
	const op = "list_sandboxes"
	if err := c.checkInitialized(op); err != nil {
		return nil, err
	}
	if req.Page < 1 || req.PageSize < 1 || req.PageSize > 200 {
		return nil, invalidArgError(op, "invalid pagination")
	}
	q := url.Values{"page": {strconv.Itoa(req.Page)}, "pageSize": {strconv.Itoa(req.PageSize)}}
	for _, state := range req.States {
		if ParseState(string(state)) == StateUnknown {
			return nil, invalidArgError(op, "invalid state")
		}
		q.Add("state", string(state))
	}
	metadata := url.Values{}
	for k, v := range req.Metadata {
		if err := validateMetadataEntry(op, k, &v); err != nil {
			return nil, err
		}
		metadata.Set(k, v)
	}
	if len(metadata) > 0 {
		q.Set("metadata", metadata.Encode())
	}
	// Deliberately no read retries: the accepted set comes from one response.
	resp, err := c.sendRequest(ctx, "GET", "/sandboxes?"+q.Encode(), nil)
	if err != nil {
		return nil, &CallError{Operation: op, Outcome: OutcomeAmbiguous, Cause: err}
	}
	if resp.statusCode != 200 {
		return nil, buildErrorCallError(op, OutcomeAmbiguous, resp)
	}
	var wire struct {
		Items      *[]json.RawMessage `json:"items"`
		Pagination *struct {
			Page        *int  `json:"page"`
			PageSize    *int  `json:"pageSize"`
			TotalItems  *int  `json:"totalItems"`
			TotalPages  *int  `json:"totalPages"`
			HasNextPage *bool `json:"hasNextPage"`
		} `json:"pagination"`
	}
	if err := decodeWireJSON(op, resp, &wire); err != nil {
		return nil, err
	}
	p := wire.Pagination
	if wire.Items == nil || p == nil || p.Page == nil || p.PageSize == nil || p.TotalItems == nil || p.TotalPages == nil || p.HasNextPage == nil {
		return nil, ambiguousBodyError(op, resp, "native: incomplete list envelope")
	}
	if *p.Page != req.Page || *p.PageSize != req.PageSize || *p.TotalItems < 0 || *p.TotalPages < 0 || len(*wire.Items) > req.PageSize {
		return nil, ambiguousBodyError(op, resp, "native: inconsistent pagination")
	}
	out := &ListSandboxesResult{Items: []Sandbox{}, Pagination: PaginationInfo{Page: *p.Page, PageSize: *p.PageSize, TotalItems: *p.TotalItems, TotalPages: *p.TotalPages, HasNextPage: *p.HasNextPage}}
	for _, b := range *wire.Items {
		item, err := decodeWireSandbox(op, &rawResponse{statusCode: 200, body: b})
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, *item)
	}
	return out, nil
}
