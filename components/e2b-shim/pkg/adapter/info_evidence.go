// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

package adapter

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

const infoMetadataPrefix = "e2b-shim-info-"
const maxInfoChunks = 48

var ErrInfoEvidence = errors.New("adapter: info evidence missing or invalid")

// InfoFacts is an operator-verified historical tuple, never a current template lookup.
// Hashes identify the retained measurement/build receipts; they are not measurements.
// DiskBytes is root block capacity, not a requested rootfs size or filesystem size.
type InfoFacts struct {
	TemplateCreatedAt     string `json:"template_created_at,omitempty"`
	ManifestRef           string `json:"manifest_ref,omitempty"`
	SourceImageURI        string `json:"source_image_uri,omitempty"`
	TemplateFormat        string `json:"template_format,omitempty"`
	Revision              string `json:"revision"`
	NativeTemplateID      string `json:"native_template_id"`
	TemplateUID           string `json:"template_uid"`
	TemplateGeneration    int64  `json:"template_generation"`
	ArtifactDigest        string `json:"artifact_digest"`
	CPUCount              int    `json:"cpu_count"`
	MemoryMiB             int    `json:"memory_mib"`
	DiskBytes             int64  `json:"disk_bytes"`
	EnvdVersion           string `json:"envd_version"`
	EnvdBinarySHA256      string `json:"envd_binary_sha256"`
	CapacityReceiptSHA256 string `json:"capacity_receipt_sha256"`
	BuildReceiptSHA256    string `json:"build_receipt_sha256"`
}

type InfoProfile struct {
	Schema    string      `json:"schema"`
	Revisions []InfoFacts `json:"revisions"`
}

// InfoEvidence is imported only after a trusted operator verifies that these
// facts describe this initialized instance. Possession of the signing key is
// an authority to attest facts; signing does not make unverified input true.
// InitReceiptSHA256 refers to actual authenticated initialization evidence,
// including the binary version, not ExpectedEnvdVersion from configuration.
type InfoEvidence struct {
	Source            string    `json:"source,omitempty"`
	NativeImageURI    string    `json:"native_image_uri,omitempty"`
	SandboxID         string    `json:"sandbox_id"`
	SandboxUID        string    `json:"sandbox_uid,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	ObservedAt        time.Time `json:"observed_at"`
	InitReceiptSHA256 string    `json:"init_receipt_sha256"`
	Facts             InfoFacts `json:"facts"`
	ReadyTransitionAt time.Time `json:"ready_transition_at"`
}

// InfoVerifier has no default facts or secret-bearing formatting paths. It is
// immutable after construction. No database, guest init or lifecycle mutation.
type InfoVerifier struct {
	facts  map[string]InfoFacts
	key    []byte
	scope  string
	client *http.Client
}

func (v InfoVerifier) String() string               { return redacted }
func (v InfoVerifier) GoString() string             { return redacted }
func (v InfoVerifier) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// LoadInfoVerifier is opt-in. An absent path keeps the existing 501 behavior.
func LoadInfoVerifier(cfg *config.Config) (*InfoVerifier, error) {
	if cfg == nil {
		return nil, ErrInfoEvidence
	}
	if cfg.InfoProfilePath == "" {
		return nil, nil
	}
	f, err := os.Open(cfg.InfoProfilePath)
	if err != nil {
		return nil, ErrInfoEvidence
	}
	defer f.Close()
	var p InfoProfile
	if decodeInfoJSON(io.LimitReader(f, 65537), &p) != nil {
		return nil, ErrInfoEvidence
	}
	return NewInfoVerifier(cfg, p, nil)
}

// NewInfoVerifier can also be used by an embedding adapter with shared admission.
// The supplied transport must not retry. Redirects and cookie jars are disabled.
func NewInfoVerifier(cfg *config.Config, p InfoProfile, client *http.Client) (*InfoVerifier, error) {
	if cfg == nil || cfg.ValidateInfoEvidence() != nil || p.Schema != "e14-instance-info-v1" || len(p.Revisions) == 0 || len(p.Revisions) > 64 {
		return nil, ErrInfoEvidence
	}
	facts := make(map[string]InfoFacts, len(p.Revisions))
	for _, f := range p.Revisions {
		if !validInfoFacts(f) || !validInfoBinding(f) || !infoFactsFit(f) {
			return nil, ErrInfoEvidence
		}
		if _, ok := facts[f.Revision]; ok {
			return nil, ErrInfoEvidence
		}
		found := false
		for _, m := range cfg.Templates {
			if m.Revision == f.Revision && m.NativeTemplateID == f.NativeTemplateID && m.ExpectedEnvdVersion == f.EnvdVersion {
				found = true
			}
		}
		if !found {
			return nil, ErrInfoEvidence
		}
		facts[f.Revision] = f
	}
	c := http.Client{Timeout: 5 * time.Second}
	if client != nil {
		c = *client
	}
	c.Timeout = 5 * time.Second
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	scope, _ := json.Marshal([]string{"e14-instance-info-v1", cfg.NativeAPIURL, cfg.AdapterID, cfg.HMACKeyVersion, cfg.InfoEvidenceKeyVersion})
	return &InfoVerifier{facts: facts, key: []byte(cfg.InfoEvidenceKey.Reveal()), scope: string(scope), client: &c}, nil
}

func validInfoHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && s == strings.ToLower(s)
}
func validInfoFacts(f InfoFacts) bool {
	return rules.ValidateLabelValue(f.Revision) == nil && len(f.NativeTemplateID) > 0 && len(f.NativeTemplateID) <= 128 && len(f.TemplateUID) > 0 && len(f.TemplateUID) <= 64 && f.TemplateGeneration > 0 && validInfoHash(f.ArtifactDigest) && f.CPUCount > 0 && f.MemoryMiB > 0 && f.DiskBytes > 0 && f.DiskBytes%(1<<20) == 0 && envdVersionPattern.MatchString(f.EnvdVersion) && !strings.HasPrefix(f.EnvdVersion, "0.0.") && validInfoHash(f.EnvdBinarySHA256) && validInfoHash(f.CapacityReceiptSHA256) && validInfoHash(f.BuildReceiptSHA256)
}
func decodeInfoJSON(r io.Reader, dst any) error {
	b, e := io.ReadAll(io.LimitReader(r, 65537))
	if e != nil || len(b) > 65536 {
		return ErrInfoEvidence
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil {
		return ErrInfoEvidence
	}
	if dec.Decode(new(any)) != io.EOF {
		return ErrInfoEvidence
	}
	return nil
}

// ReadInfoEvidence reads a local operator evidence input, without signing or I/O
// to native services. It is separate from the approved immutable profile.
func ReadInfoEvidence(r io.Reader) (InfoEvidence, error) {
	var e InfoEvidence
	err := decodeInfoJSON(r, &e)
	return e, err
}

func (v *InfoVerifier) mac(payload []byte) []byte {
	m := hmac.New(sha256.New, v.key)
	m.Write([]byte(v.scope))
	m.Write([]byte{0})
	m.Write(payload)
	return m.Sum(nil)
}

// Seal creates a label-safe native metadata patch from already verified facts.
// It never sends the patch. The output must be reviewed and applied separately
// to the identified native object using existing metadata PATCH authorization.
func (v *InfoVerifier) Seal(e InfoEvidence) (native.MetadataPatch, error) {
	if v == nil || !isValidSandboxID(e.SandboxID) || len(e.SandboxID) > 128 || len(e.SandboxUID) > 64 || (e.SandboxUID == "" && e.Source != autoInfoSource) || e.CreatedAt.IsZero() || e.ReadyTransitionAt.IsZero() || e.ObservedAt.Before(e.ReadyTransitionAt) || e.ObservedAt.Before(e.CreatedAt) || !validInfoHash(e.InitReceiptSHA256) {
		return nil, ErrInfoEvidence
	}
	f, ok := v.facts[e.Facts.Revision]
	if !ok || f != e.Facts {
		return nil, ErrInfoEvidence
	}
	b, err := json.Marshal(e)
	if err != nil {
		return nil, ErrInfoEvidence
	}
	encoded := base64.RawURLEncoding.EncodeToString(b)
	n := (len(encoded) + 59) / 60
	if n > maxInfoChunks {
		return nil, ErrInfoEvidence
	}
	patch := make(native.MetadataPatch)
	put := func(k, val string) { patch[infoMetadataPrefix+k] = &val }
	put("n", strconv.Itoa(n))
	put("sig", "v"+base64.RawURLEncoding.EncodeToString(v.mac(b))+"v")
	for i := range maxInfoChunks {
		k := infoMetadataPrefix + strconv.Itoa(i)
		if i < n {
			s := "v" + encoded[i*60:min((i+1)*60, len(encoded))] + "v"
			patch[k] = &s
		} else {
			patch[k] = nil
		}
	}
	return patch, nil
}

func (v *InfoVerifier) verify(s *native.Sandbox, revision string, now time.Time) (InfoEvidence, error) {
	var e InfoEvidence
	n, err := strconv.Atoi(s.Metadata[infoMetadataPrefix+"n"])
	if err != nil || n < 1 || n > maxInfoChunks {
		return e, ErrInfoEvidence
	}
	// The decoder below requires n chunks, the count and the signature.
	// Extra reserved keys indicate a mixed or partially replaced capsule.
	reserved := 0
	for key := range s.Metadata {
		if strings.HasPrefix(key, infoMetadataPrefix) {
			reserved++
		}
	}
	if reserved != n+2 || s.Metadata[infoMetadataPrefix+"n"] != strconv.Itoa(n) {
		return e, ErrInfoEvidence
	}
	var encoded strings.Builder
	for i := range n {
		val := s.Metadata[infoMetadataPrefix+strconv.Itoa(i)]
		if len(val) < 3 || len(val) > 62 || val[0] != 'v' || val[len(val)-1] != 'v' {
			return e, ErrInfoEvidence
		}
		encoded.WriteString(val[1 : len(val)-1])
	}
	b, err := base64.RawURLEncoding.DecodeString(encoded.String())
	if err != nil {
		return e, ErrInfoEvidence
	}
	sig := s.Metadata[infoMetadataPrefix+"sig"]
	if len(sig) != 45 || sig[0] != 'v' || sig[44] != 'v' {
		return e, ErrInfoEvidence
	}
	mac, err := base64.RawURLEncoding.DecodeString(sig[1:44])
	if err != nil || !hmac.Equal(mac, v.mac(b)) {
		return e, ErrInfoEvidence
	}
	if decodeInfoJSON(bytes.NewReader(b), &e) != nil || e.SandboxID != s.ID || (e.SandboxUID == "" && e.Source != autoInfoSource) || !e.CreatedAt.Equal(s.CreatedAt) || s.Status.LastTransitionAt == nil || !e.ReadyTransitionAt.Equal(*s.Status.LastTransitionAt) || e.ObservedAt.Before(e.CreatedAt) || e.ObservedAt.After(now) || !validInfoHash(e.InitReceiptSHA256) || e.Facts.Revision != revision {
		return e, ErrInfoEvidence
	}
	f, ok := v.facts[revision]
	if !ok || f != e.Facts {
		return e, ErrInfoEvidence
	}
	if e.Source != "" && (e.Source != autoInfoSource || e.NativeImageURI != infoImageURI(f) || s.ImageURI != e.NativeImageURI || !hasInfoBinding(f) || e.InitReceiptSHA256 != initObservationDigest(e)) {
		return e, ErrInfoEvidence
	}
	return e, nil
}

// Reserve room for both supported capsule forms at profile-load time, rather
// than accepting an unusable mapping and failing after an allocation.
func infoFactsFit(f InfoFacts) bool {
	t := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	e := InfoEvidence{SandboxID: strings.Repeat("s", 128), SandboxUID: strings.Repeat("u", 64), CreatedAt: t, ObservedAt: t, ReadyTransitionAt: t, Facts: f, InitReceiptSHA256: strings.Repeat("0", 64)}
	if hasInfoBinding(f) {
		e.Source = autoInfoSource
		e.NativeImageURI = infoImageURI(f)
	}
	b, err := json.Marshal(e)
	return err == nil && base64.RawURLEncoding.EncodedLen(len(b)) <= maxInfoChunks*60
}
