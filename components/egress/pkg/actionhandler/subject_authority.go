// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package actionhandler

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
)

const SubjectAuthorityVersion = "sandbox.fast.io/subject-authority/v1"

// SubjectAuthority is an assertion by the private Actions owner. Sequence
// orders deliveries for this handler instance, including terminal removal.
type SubjectAuthority struct {
	Version           string `json:"version"`
	HandlerInstanceID string `json:"handlerInstanceId"`
	Sequence          uint64 `json:"sequence"`
	Kind              string `json:"kind"`
	ProofID           string `json:"proofId,omitempty"`
	TemplateStateID   string `json:"templateStateId,omitempty"`
	FileSHA256        string `json:"fileSha256,omitempty"`
}

func (a *SubjectAuthority) UnmarshalJSON(data []byte) error {
	type wire SubjectAuthority
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*wire)(a))
}

func (a SubjectAuthority) ValidFor(e *Envelope) bool {
	if a.Version != SubjectAuthorityVersion || a.HandlerInstanceID == "" || len(a.HandlerInstanceID) > 128 ||
		a.Sequence == 0 || len(a.ProofID) > 128 || len(a.TemplateStateID) > 128 {
		return false
	}
	if e.Operation == OperationRemoveBinding {
		return a.Kind == "retire" && a.ProofID == "" && a.FileSHA256 == "" && a.TemplateStateID == ""
	}
	if e.Operation != OperationSetBinding || e.Binding == nil {
		return false
	}
	if e.Binding.IsRemoval() {
		return a.Kind == "withdraw" && a.ProofID == "" && a.FileSHA256 == "" && a.TemplateStateID == ""
	}
	switch a.Kind {
	case "confirmed-fresh", "recover-empty":
		return a.ProofID != "" && a.FileSHA256 == "" && a.TemplateStateID == ""
	case "known-empty-template":
		return a.ProofID != "" && a.FileSHA256 == "" && a.TemplateStateID != ""
	case "recover-active":
		_, err := hex.DecodeString(a.FileSHA256)
		return len(a.FileSHA256) == 64 && strings.ToLower(a.FileSHA256) == a.FileSHA256 && err == nil &&
			a.ProofID == "" && a.TemplateStateID == ""
	}
	return false
}
