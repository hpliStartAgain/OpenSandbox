// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

// info-evidence emits a native metadata PATCH candidate. It performs no network
// requests. Only a trusted operator may supply verified evidence and the HMAC
// key. Applying the output is a separately authorized native metadata write.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
)

func main() {
	cfgPath := flag.String("config", "", "minimal evidence-only config containing info_profile_path")
	evidencePath := flag.String("evidence", "", "operator-verified instance evidence JSON")
	capacityPath := flag.String("capacity-receipt", "", "retained instance capacity receipt")
	buildPath := flag.String("build-receipt", "", "retained artifact and envd binary build receipt")
	initPath := flag.String("init-receipt", "", "retained actual authenticated initialization receipt")
	flag.Parse()
	if *cfgPath == "" || *evidencePath == "" || flag.NArg() != 0 {
		fail()
	}
	cfg, err := config.LoadInfoSigner(config.Source{Path: *cfgPath})
	if err != nil {
		fail()
	}
	verifier, err := adapter.LoadInfoVerifier(cfg)
	if err != nil || verifier == nil {
		fail()
	}
	f, err := os.Open(*evidencePath)
	if err != nil {
		fail()
	}
	defer f.Close()
	e, err := adapter.ReadInfoEvidence(f)
	if err != nil {
		fail()
	}
	if !receiptMatches(*capacityPath, e.Facts.CapacityReceiptSHA256) || !receiptMatches(*buildPath, e.Facts.BuildReceiptSHA256) || !receiptMatches(*initPath, e.InitReceiptSHA256) {
		fail()
	}
	patch, err := verifier.Seal(e)
	if err != nil {
		fail()
	}
	if json.NewEncoder(os.Stdout).Encode(patch) != nil {
		fail()
	}
}
func fail() {
	fmt.Fprintln(os.Stderr, "info-evidence: invalid configuration or verified evidence input")
	os.Exit(1)
}

// Hash checks establish retained-byte identity, not the truth of a receipt.
// Its issuer, instance binding and measurement semantics require operator review.
func receiptMatches(path, want string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (16<<20)+1))
	return err == nil && n <= 16<<20 && hex.EncodeToString(h.Sum(nil)) == want
}
