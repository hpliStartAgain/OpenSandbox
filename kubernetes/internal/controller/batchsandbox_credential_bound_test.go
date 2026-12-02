// Copyright 2026 The OpenSandbox Authors
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	sandboxv1alpha1 "github.com/alibaba/OpenSandbox/sandbox-k8s/apis/sandbox/v1alpha1"
)

func TestCredentialBoundPodOwnership(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true, BinaryAssetsDirectory: getFirstFoundEnvTestBinaryDir(),
	}
	cfg, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, env.Stop()) })
	api, err := client.NewWithWatch(cfg, client.Options{Scheme: testscheme})
	require.NoError(t, err)
	ctx := context.Background()
	r := &BatchSandboxReconciler{Client: api, APIReader: api}
	newSandbox := func(name string) *sandboxv1alpha1.BatchSandbox {
		bs := &sandboxv1alpha1.BatchSandbox{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name},
			Spec: sandboxv1alpha1.BatchSandboxSpec{Replicas: ptr.To(int32(1)), Template: &corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "sandbox", Image: "test"}},
					SchedulingGates: []corev1.PodSchedulingGate{{Name: "other.example/gate"}, {Name: credentialBoundGate}}},
			}},
		}
		require.NoError(t, api.Create(ctx, bs))
		bs.Annotations = map[string]string{credentialBoundOwner: string(bs.UID)}
		require.NoError(t, api.Update(ctx, bs))
		return bs
	}
	getPod := func(bs *sandboxv1alpha1.BatchSandbox) *corev1.Pod {
		pod := &corev1.Pod{}
		require.NoError(t, api.Get(ctx, client.ObjectKey{Namespace: bs.Namespace, Name: bs.Name + "-0"}, pod))
		return pod
	}
	t.Run("competing creates and restart after UID commit", func(t *testing.T) {
		bs := newSandbox("race")
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for range 2 {
			wg.Add(1)
			go func(candidate *sandboxv1alpha1.BatchSandbox) {
				defer wg.Done()
				_, _, err := r.credentialBoundLaunch(ctx, candidate)
				errs <- err
			}(bs.DeepCopy())
		}
		wg.Wait()
		first, second := <-errs, <-errs
		require.True(t, first == nil && apierrors.IsConflict(second) || second == nil && apierrors.IsConflict(first))
		require.NoError(t, api.Get(ctx, client.ObjectKeyFromObject(bs), bs))
		pod := getPod(bs)
		require.Equal(t, string(pod.UID), bs.Annotations[credentialBoundPod])
		require.True(t, hasCredentialGate(&pod.Spec))
		_, reason, err := r.credentialBoundLaunch(ctx, bs)
		require.NoError(t, err)
		require.Empty(t, reason)
		pod = getPod(bs)
		require.Equal(t, []corev1.PodSchedulingGate{{Name: "other.example/gate"}}, pod.Spec.SchedulingGates)
		require.Equal(t, string(pod.UID), pod.Annotations[credentialBoundPod])
	})
	t.Run("original disappears before observation", func(t *testing.T) {
		bs := newSandbox("disappeared")
		var successor *corev1.Pod
		cl := interceptor.NewClient(api, interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			pod := obj.(*corev1.Pod)
			successor = pod.DeepCopy()
			require.NoError(t, c.Create(ctx, pod, opts...))
			require.NoError(t, c.Delete(ctx, pod, client.GracePeriodSeconds(0)))
			require.NoError(t, c.Create(ctx, successor))
			return nil
		}})
		winner := &BatchSandboxReconciler{Client: cl, APIReader: api}
		_, _, err := winner.credentialBoundLaunch(ctx, bs)
		require.NoError(t, err)
		_, reason, err := r.credentialBoundLaunch(ctx, bs)
		require.NoError(t, err)
		require.NotEmpty(t, reason)
		require.NotEqual(t, string(successor.UID), bs.Annotations[credentialBoundPod])
		require.True(t, hasCredentialGate(&getPod(bs).Spec))
	})
	t.Run("stale release cannot unlock a successor", func(t *testing.T) {
		bs := newSandbox("stale-release")
		_, _, err := r.credentialBoundLaunch(ctx, bs)
		require.NoError(t, err)
		cl := interceptor.NewClient(api, interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			pod := obj.(*corev1.Pod)
			require.NoError(t, c.Delete(ctx, pod, client.GracePeriodSeconds(0)))
			replacement := pod.DeepCopy()
			replacement.ObjectMeta = metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace, OwnerReferences: pod.OwnerReferences}
			replacement.Spec = *bs.Spec.Template.Spec.DeepCopy()
			require.NoError(t, c.Create(ctx, replacement))
			return c.Patch(ctx, obj, patch, opts...)
		}})
		stale := &BatchSandboxReconciler{Client: cl, APIReader: api}
		_, _, err = stale.credentialBoundLaunch(ctx, bs)
		require.Error(t, err)
		current := getPod(bs)
		require.True(t, hasCredentialGate(&current.Spec))
		require.Empty(t, current.Annotations[credentialBoundPod])
		require.NotEqual(t, string(current.UID), bs.Annotations[credentialBoundPod])
	})
	t.Run("lost create response never adopts or posts again", func(t *testing.T) {
		bs := newSandbox("ambiguous")
		lost := errors.New("response lost")
		cl := interceptor.NewClient(api, interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			require.NoError(t, c.Create(ctx, obj, opts...))
			return lost
		}})
		winner := &BatchSandboxReconciler{Client: cl, APIReader: api}
		_, _, err := winner.credentialBoundLaunch(ctx, bs)
		require.ErrorIs(t, err, lost)
		require.NoError(t, api.Get(ctx, client.ObjectKeyFromObject(bs), bs))
		require.Equal(t, creatingCredentialPod, bs.Annotations[credentialBoundPod])
		for range 2 {
			got, _, err := r.credentialBoundLaunch(ctx, bs)
			require.NoError(t, err)
			require.Nil(t, got)
		}
		require.True(t, hasCredentialGate(&getPod(bs).Spec))
	})
}
