// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sandboxv1alpha1 "github.com/alibaba/OpenSandbox/sandbox-k8s/apis/sandbox/v1alpha1"
	"github.com/alibaba/OpenSandbox/sandbox-k8s/internal/utils"
)

// The lifecycle server creates a gated template and arms only the UID returned
// by CREATE. The controller owns the separate, write-once Pod reservation.
const (
	credentialBoundOwner  = "sandbox.opensandbox.io/credential-bound-owner"
	credentialBoundPod    = "sandbox.opensandbox.io/credential-bound-pod"
	credentialBoundGate   = "sandbox.opensandbox.io/credential-bound-startup"
	creatingCredentialPod = "creating"
	rejectedCredentialPod = "rejected"
)

func hasCredentialGate(spec *corev1.PodSpec) bool {
	return slices.Contains(spec.SchedulingGates, corev1.PodSchedulingGate{Name: credentialBoundGate})
}

func credentialBoundSandbox(bs *sandboxv1alpha1.BatchSandbox) bool {
	if _, ok := bs.Annotations[credentialBoundOwner]; ok {
		return true
	}
	if _, ok := bs.Annotations[credentialBoundPod]; ok {
		return true
	}
	if bs.Spec.Template == nil {
		return false
	}
	if hasCredentialGate(&bs.Spec.Template.Spec) {
		return true
	}
	// Earlier opt-in templates have only a Pod-local fence. Never rebuild one.
	for _, c := range bs.Spec.Template.Spec.InitContainers {
		if c.Name == "egress" && slices.Equal(c.Command, []string{"/opt/opensandbox-egress/start-credential-bound.sh"}) {
			return true
		}
	}
	return false
}

func (r *BatchSandboxReconciler) reconcileCredentialBoundSandbox(ctx context.Context, bs *sandboxv1alpha1.BatchSandbox) (time.Duration, error) {
	owner := bs.Annotations[credentialBoundOwner]
	if owner == "pending" {
		return 0, nil // Only the original server CREATE may arm this resource.
	}
	var pods []*corev1.Pod
	var failure string
	tmpl := bs.Spec.Template
	if bs.UID == "" || owner != string(bs.UID) || tmpl == nil || !hasCredentialGate(&tmpl.Spec) ||
		bs.Spec.Replicas == nil || *bs.Spec.Replicas != 1 || bs.Spec.PoolRef != "" ||
		len(bs.Spec.ShardPatches) != 0 || bs.Spec.TaskTemplate != nil ||
		tmpl.Annotations[credentialBoundOwner] != "" || tmpl.Annotations[credentialBoundPod] != "" {
		failure = "The BatchSandbox cannot prove ownership of a single credential-bound Pod. Create a new sandbox."
	} else {
		pod, reason, err := r.credentialBoundLaunch(ctx, bs)
		if err != nil {
			return 0, err
		}
		if pod != nil {
			pods = append(pods, pod)
		}
		failure = reason
	}
	view := buildRuntimeView(bs, pods)
	if failure != "" {
		view.status.Phase = sandboxv1alpha1.BatchSandboxPhaseFailed
		setConditionInStatus(view.status, sandboxv1alpha1.BatchSandboxConditionPodFailed, sandboxv1alpha1.ConditionTrue, "CredentialBoundPodUnavailable", failure)
		applyBatchSandboxPhaseConditions(view.status)
	}
	if pause := bs.Spec.Pause; pause != nil {
		condition := sandboxv1alpha1.BatchSandboxConditionResumeFailed
		if *pause {
			condition = sandboxv1alpha1.BatchSandboxConditionPauseFailed
		}
		setConditionInStatus(view.status, condition, sandboxv1alpha1.ConditionTrue, "CredentialBoundPod", "Pause and resume are unsupported for a credential-bound Pod.")
	}
	view.status.PauseObservedGeneration = bs.Generation
	wait, errs := r.persistRuntimeView(ctx, bs, view)
	return wait, errors.Join(errs...)
}

func (r *BatchSandboxReconciler) credentialBoundLaunch(ctx context.Context, bs *sandboxv1alpha1.BatchSandbox) (*corev1.Pod, string, error) {
	const lost = "The original credential-bound Pod is unavailable. Create a new sandbox and reapply its Vault."
	key := client.ObjectKey{Namespace: bs.Namespace, Name: bs.Name + "-0"}
	claim, reserved := bs.Annotations[credentialBoundPod]
	if !reserved {
		pod, err := utils.GetPodFromTemplate(bs.Spec.Template, bs, metav1.NewControllerRef(bs, sandboxv1alpha1.GroupVersion.WithKind("BatchSandbox")))
		if err != nil {
			return nil, "", err
		}
		if err := applyPodLabelOverrides(bs, pod); err != nil {
			return nil, "", err
		}
		pod.Namespace, pod.Name = key.Namespace, key.Name
		pod.Labels[labelBatchSandboxPodIndexKey] = "0"
		pod.Labels[labelBatchSandboxNameKey] = bs.Name
		before := bs.DeepCopy()
		bs.Annotations[credentialBoundPod] = creatingCredentialPod
		if err := r.Patch(ctx, bs, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return nil, "", err
		}
		// Only the successful POST response can identify the original Pod.
		// A crash or ambiguous response here leaves the template locked.
		err = r.Create(ctx, pod)
		result := string(pod.UID)
		switch {
		case apierrors.IsAlreadyExists(err), apierrors.IsInvalid(err), apierrors.IsForbidden(err):
			result = rejectedCredentialPod
		case err != nil:
			return nil, "", fmt.Errorf("create reserved credential-bound Pod: %w", err)
		case result == "":
			return nil, "", fmt.Errorf("API server returned a Pod without a UID")
		}
		// Ignore unrelated parent writes between reserve and CREATE. This
		// transition tests the exact incarnation and the outstanding reservation.
		data, err := json.Marshal([]map[string]string{
			{"op": "test", "path": "/metadata/uid", "value": string(bs.UID)},
			{"op": "test", "path": "/metadata/annotations/sandbox.opensandbox.io~1credential-bound-pod", "value": creatingCredentialPod},
			{"op": "replace", "path": "/metadata/annotations/sandbox.opensandbox.io~1credential-bound-pod", "value": result},
		})
		if err != nil {
			return nil, "", err
		}
		return nil, "", r.Patch(ctx, bs, client.RawPatch(types.JSONPatchType, data))
	}
	if claim == rejectedCredentialPod {
		return nil, "Kubernetes rejected the initial credential-bound Pod creation. Create a new sandbox.", nil
	}
	if claim == creatingCredentialPod {
		// Another reconciler may still be issuing CREATE. Never adopt by
		// name, even when a gated Pod is visible after a controller restart.
		return nil, "", nil
	}

	pod := &corev1.Pod{}
	if err := r.APIReader.Get(ctx, key, pod); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, lost, nil
		}
		return nil, "", err
	}
	if pod.UID == "" || claim != string(pod.UID) || !metav1.IsControlledBy(pod, bs) || pod.DeletionTimestamp != nil {
		return nil, lost, nil
	}
	if hasCredentialGate(&pod.Spec) {
		// Publish both startup proofs on the same Pod version. A same-name
		// successor cannot receive an update for the original UID and RV.
		gates := slices.DeleteFunc(pod.Spec.SchedulingGates, func(g corev1.PodSchedulingGate) bool {
			return g.Name == credentialBoundGate
		})
		data, err := json.Marshal(map[string]any{
			"metadata": map[string]any{"uid": pod.UID, "resourceVersion": pod.ResourceVersion, "annotations": map[string]string{credentialBoundPod: claim}},
			"spec":     map[string]any{"schedulingGates": gates},
		})
		if err != nil {
			return nil, "", err
		}
		return nil, "", r.Patch(ctx, pod, client.RawPatch(types.MergePatchType, data))
	}
	if pod.Annotations[credentialBoundPod] != claim {
		return nil, lost, nil
	}
	return pod, "", nil
}
