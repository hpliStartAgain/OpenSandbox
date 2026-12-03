// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package config

import (
	"encoding/json"
	"errors"
	"os"
)

const evidenceKeyField = "info_evidence_key"

var evidenceKeySpec = secretSpec{evidenceKeyField, "E2B_SHIM_INFO_EVIDENCE_KEY"}

func (c *Config) loadEvidenceKey(raw map[string]json.RawMessage, lookup func(string) (string, bool)) error {
	var ref *SecretRef
	if msg, ok := raw[evidenceKeyField]; ok {
		ref = &SecretRef{}
		if err := decodeStrict(evidenceKeyField, msg, ref); err != nil {
			return err
		}
	}
	_, valueSet := lookup(evidenceKeySpec.envName)
	_, fileSet := lookup(evidenceKeySpec.envName + "_FILE")
	if ref == nil && !valueSet && !fileSet && c.InfoProfilePath == "" {
		return nil
	}
	key, err := resolveSecret(evidenceKeySpec, ref, lookup)
	if err != nil {
		return err
	}
	c.InfoEvidenceKey = key
	return c.ValidateInfoEvidence()
}

// ValidateInfoEvidence refuses implicit token/control-key reuse. A signer may
// have only this dedicated key; a runtime keeps its existing credentials separate.
func (c *Config) ValidateInfoEvidence() error {
	if c.InfoEvidenceKey.IsZero() || len(c.InfoEvidenceKey.Reveal()) < 32 || !isValidLabelValue(c.InfoEvidenceKeyVersion) {
		return errors.New("info evidence: dedicated key and key version are required")
	}
	for _, other := range []Secret{c.HMACKey, c.NativeAPIKey, c.AdapterAPIKey} {
		if !other.IsZero() && c.InfoEvidenceKey.Equal(other.Reveal()) {
			return errors.New("info evidence: key must differ from token and control keys")
		}
	}
	return nil
}

// LoadInfoSigner reads only the evidence authority's minimal configuration.
// Control/token credential fields are rejected, never resolved. Its env lookup
// never consults native_api_key, adapter_api_key, hmac_key or their overrides.
func LoadInfoSigner(src Source) (*Config, error) {
	lookup := src.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	data, err := os.ReadFile(src.Path)
	if err != nil {
		return nil, errors.New("info signer: configuration is not readable")
	}
	var raw map[string]json.RawMessage
	if decodeStrict("info signer", data, &raw) != nil || raw == nil {
		return nil, errors.New("info signer: invalid configuration")
	}
	allowed := map[string]bool{"info_profile_path": true, "native_api_url": true, "adapter_id": true, "hmac_key_version": true, "info_evidence_key_version": true, "templates": true, evidenceKeyField: true}
	for k := range raw {
		if !allowed[k] {
			return nil, errors.New("info signer: unexpected field")
		}
	}
	cfg := &Config{}
	for _, f := range stringFields {
		if allowed[f.key] {
			if err := decodeField(raw, f.key, f.dst(cfg)); err != nil {
				return nil, err
			}
		}
	}
	if err := decodeTemplates("templates", raw["templates"], &cfg.Templates); err != nil {
		return nil, err
	}
	cfg.NativeAPIURL, err = normalizeNativeURL(cfg.NativeAPIURL)
	if err != nil {
		return nil, err
	}
	if cfg.InfoProfilePath == "" || !isValidLabelValue(cfg.AdapterID) || !isValidLabelValue(cfg.HMACKeyVersion) || cfg.validateTemplates() != nil {
		return nil, errors.New("info signer: invalid scope or mappings")
	}
	if err := cfg.loadEvidenceKey(raw, lookup); err != nil {
		return nil, err
	}
	return cfg, nil
}
