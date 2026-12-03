// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

const listCursorTTL = time.Minute

type listCursor struct {
	Version    int    `json:"v"`
	Query      string `json:"q"`
	Collection string `json:"c"`
	Offset     int    `json:"o"`
	Expires    int64  `json:"e"`
}

func listHash(value any) string {
	b, _ := json.Marshal(value)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (h *Handler) listCursorMAC(body []byte) []byte {
	m := hmac.New(sha256.New, h.listCursorKey[:])
	m.Write(body)
	return m.Sum(nil)
}
func (h *Handler) encodeListCursor(c listCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(h.listCursorMAC(b))
}
func (h *Handler) decodeListCursor(token string, query string) (listCursor, string) {
	var c listCursor
	if len(token) > 2048 {
		return c, "invalid_list_cursor"
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return c, "invalid_list_cursor"
	}
	b, e1 := base64.RawURLEncoding.DecodeString(parts[0])
	sig, e2 := base64.RawURLEncoding.DecodeString(parts[1])
	if e1 != nil || e2 != nil || !hmac.Equal(sig, h.listCursorMAC(b)) {
		return c, "invalid_list_cursor"
	}
	if decodeInfoJSON(bytes.NewReader(b), &c) != nil || c.Version != 1 || c.Query != query || c.Offset < 1 || c.Offset >= 200 || len(c.Collection) != 64 {
		return c, "invalid_list_cursor"
	}
	now := h.clock().Unix()
	if c.Expires <= now || c.Expires > now+int64(listCursorTTL/time.Second) {
		return c, "list_cursor_expired"
	}
	return c, ""
}
