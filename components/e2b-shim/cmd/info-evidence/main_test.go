// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestReceiptIdentityRequiresRetainedBytes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "receipt.json")
	b := []byte(`{"synthetic":"receipt"}`)
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(b))
	if !receiptMatches(p, digest) {
		t.Fatal("did not accept matching bytes")
	}
	if receiptMatches(p, digest[:60]+"0000") || receiptMatches(p+"missing", digest) {
		t.Fatal("accepted wrong source")
	}
	if err := os.WriteFile(p, append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if receiptMatches(p, digest) {
		t.Fatal("accepted changed receipt")
	}
}
