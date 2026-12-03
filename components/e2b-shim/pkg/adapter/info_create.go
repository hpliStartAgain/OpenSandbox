// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
package adapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/native"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

const autoInfoSource = "approved-native-template-v1"

type infoTemplateReader interface {
	GetInfoTemplate(context.Context, string) (*native.InfoTemplate, error)
}

type infoCreatePlan struct {
	facts             InfoFacts
	reader            infoTemplateReader
	anchor            *infoCreateAnchor
	templateCreatedAt time.Time
}

func hasInfoBinding(f InfoFacts) bool {
	return f.TemplateCreatedAt != "" || f.ManifestRef != "" || f.SourceImageURI != "" || f.TemplateFormat != ""
}
func validInfoBinding(f InfoFacts) bool {
	if !hasInfoBinding(f) {
		return true
	} // Legacy manual evidence remains explicit.
	created, err := time.Parse(time.RFC3339Nano, f.TemplateCreatedAt)
	if err != nil || created.IsZero() || len(f.ManifestRef) > 384 || len(f.SourceImageURI) > 256 {
		return false
	}
	index := strings.LastIndex(f.SourceImageURI, "@sha256:")
	if index < 1 || !validInfoHash(f.SourceImageURI[index+8:]) || hasWhitespaceOrControl(f.SourceImageURI) || strings.Count(f.SourceImageURI, "@") != 1 || strings.Contains(f.SourceImageURI, "://") || strings.ContainsAny(f.SourceImageURI, "?#\\") {
		return false
	}
	ref, err := url.Parse(f.ManifestRef)
	if err != nil || ref.Host == "" || ref.User != nil || ref.RawQuery != "" || ref.Fragment != "" {
		return false
	}
	switch f.TemplateFormat {
	case "native":
		return ref.Scheme == "s3" && strings.Contains(ref.Path, f.ArtifactDigest[:16])
	case "overlaybd":
		return ref.Scheme == "oci" && strings.HasSuffix(f.ManifestRef, "@sha256:"+f.ArtifactDigest)
	default:
		return false
	}
}
func infoImageURI(f InfoFacts) string {
	if f.TemplateFormat == "overlaybd" {
		return f.ManifestRef
	}
	return f.NativeTemplateID
}

func templateMatches(t *native.InfoTemplate, f InfoFacts) bool {
	if t == nil {
		return false
	}
	created, err := time.Parse(time.RFC3339Nano, f.TemplateCreatedAt)
	return err == nil && t.TemplateID == f.NativeTemplateID && t.CreatedAt.Equal(created) && t.Image == f.SourceImageURI && t.Format == f.TemplateFormat && t.Status.Phase == "Succeeded" && t.Status.ManifestRef == f.ManifestRef
}

// prepareInfoCreate verifies an approved immutable mapping through the same
// authenticated native API. It does not treat template resource declarations as
// measurements; machine/block facts were measured for the pinned artifact.
func (h *Handler) prepareInfoCreate(ctx context.Context, t rules.ResolvedTemplate) (*infoCreatePlan, error) {
	if h.info == nil {
		return nil, nil
	}
	f, ok := h.info.facts[t.Revision]
	if !ok || !hasInfoBinding(f) {
		return nil, nil
	}
	reader, ok := h.native.(infoTemplateReader)
	if !ok {
		return nil, ErrInfoEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	actual, err := reader.GetInfoTemplate(ctx, f.NativeTemplateID)
	if err != nil || !templateMatches(actual, f) || actual.CreatedAt.After(h.clock()) {
		return nil, ErrInfoEvidence
	}
	return &infoCreatePlan{facts: f, reader: reader, templateCreatedAt: actual.CreatedAt}, nil
}

// initObservationDigest retains only facts produced by the trusted create/init
// path. It contains no token, env values, inferred UID, or template defaults.
func initObservationDigest(e InfoEvidence) string {
	b, _ := json.Marshal(struct {
		ID, Revision, ActualEnvdVersion string
		CreatedAt, ObservedAt, ReadyAt  time.Time
	}{e.SandboxID, e.Facts.Revision, e.Facts.EnvdVersion, e.CreatedAt, e.ObservedAt, e.ReadyTransitionAt})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// infoCreateAnchor captures the first authoritative Running GET before init.
// The POST request-clock timestamp is deliberately not an identity source.
type infoCreateAnchor struct {
	id, image, adapter, keyVersion, revision string
	createdAt, readyAt                       time.Time
}

func (h *Handler) anchorInfoCreate(id string, plan *infoCreatePlan, s *native.Sandbox) error {
	if plan == nil {
		return nil
	}
	if !h.infoCreateObject(s, id, plan.facts) || s.Status.LastTransitionAt.IsZero() || s.CreatedAt.Before(plan.templateCreatedAt) {
		return ErrInfoEvidence
	}
	plan.anchor = &infoCreateAnchor{id: id, image: s.ImageURI, adapter: s.Metadata[rules.MetaKeyAdapterID], keyVersion: s.Metadata[rules.MetaKeyHMACKeyVersion], revision: s.Metadata[rules.MetaKeyRevision], createdAt: s.CreatedAt, readyAt: *s.Status.LastTransitionAt}
	return nil
}
func (h *Handler) sameInfoCreate(s *native.Sandbox, id string, plan *infoCreatePlan) bool {
	a := plan.anchor
	return a != nil && h.infoCreateObject(s, id, plan.facts) && s.ID == a.id && s.ImageURI == a.image && s.CreatedAt.Equal(a.createdAt) && s.Status.LastTransitionAt.Equal(a.readyAt) && s.Metadata[rules.MetaKeyAdapterID] == a.adapter && s.Metadata[rules.MetaKeyHMACKeyVersion] == a.keyVersion && s.Metadata[rules.MetaKeyRevision] == a.revision
}
func (h *Handler) confirmInfoTemplate(ctx context.Context, plan *infoCreatePlan) bool {
	template, err := plan.reader.GetInfoTemplate(ctx, plan.facts.NativeTemplateID)
	return err == nil && templateMatches(template, plan.facts)
}

// recordInfoCreate is the only new write: one existing metadata PATCH, after
// actual init and before admission. Every read must match the pre-init anchor.
// Cache-lagged GETs may omit the capsule; only bounded reads, never a replayed
// mutation, can establish the exact instance's complete persisted evidence.
func (h *Handler) recordInfoCreate(ctx context.Context, id string, plan *infoCreatePlan, init *EnvdInitResult) error {
	if plan == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, min(h.readinessTimeout, 10*time.Second))
	defer cancel()
	f := plan.facts
	s, err := h.native.GetSandbox(ctx, id)
	if err != nil || !h.sameInfoCreate(s, id, plan) || init == nil || init.EnvdVersion != f.EnvdVersion || !h.confirmInfoTemplate(ctx, plan) {
		return ErrInfoEvidence
	}
	a := plan.anchor
	e := InfoEvidence{Source: autoInfoSource, NativeImageURI: a.image, SandboxID: a.id, CreatedAt: a.createdAt, ObservedAt: h.clock().UTC(), ReadyTransitionAt: a.readyAt, Facts: f}
	e.Facts.EnvdVersion = init.EnvdVersion
	e.InitReceiptSHA256 = initObservationDigest(e)
	patch, err := h.info.Seal(e)
	if err != nil {
		return err
	}
	_, writeErr := h.native.PatchMetadata(ctx, id, patch)
	if writeErr != nil && native.IsDefiniteFailure(writeErr) {
		return ErrInfoEvidence
	}
	for {
		after, err := h.native.GetSandbox(ctx, id)
		if err != nil || !h.sameInfoCreate(after, id, plan) {
			return ErrInfoEvidence
		}
		if after.Metadata[infoMetadataPrefix+"n"] != "" {
			persisted, err := h.info.verify(after, f.Revision, h.clock())
			if err != nil || persisted != e || !h.confirmInfoTemplate(ctx, plan) {
				return ErrInfoEvidence
			}
			return nil
		}
		// The old pre-PATCH cache entry has no capsule at all. Partial or malformed
		// evidence is not a cache miss and must never be promoted by waiting.
		for key := range after.Metadata {
			if strings.HasPrefix(key, infoMetadataPrefix) {
				return ErrInfoEvidence
			}
		}
		timer := time.NewTimer(h.readinessPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrInfoEvidence
		case <-timer.C:
		}
	}
}
func (h *Handler) infoCreateObject(s *native.Sandbox, id string, f InfoFacts) bool {
	if s == nil || s.ID != id || s.ImageURI != infoImageURI(f) || s.Status.State != native.StateRunning || s.Status.LastTransitionAt == nil || s.CreatedAt.IsZero() || s.ExpiresAt == nil || !s.ExpiresAt.After(h.clock()) {
		return false
	}
	own := rules.DecodeSandboxOwnership(s.Metadata, h.adapterID, h.hmacKeyVersion, h.catalog)
	return own.Owned && own.Revision == f.Revision
}
