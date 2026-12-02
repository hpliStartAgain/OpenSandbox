// Copyright 2026 The OpenSandbox Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fastsandboxnft

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/nftables"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/stretchr/testify/require"
)

func TestSubjectCutoverDNSAndRetirement(t *testing.T) {
	r := &fakeRunner{}
	a := NewApplier(r.Run, Options{SubjectCutover: true, MitmRedirectPort: 18081})
	ctx := context.Background()
	s := subject.FromSandboxUID("cut")
	b := subject.FromSandboxUID("other")
	att := testSlot("cut", "10.0.0.5")
	other := testSlot("other", "10.0.0.6")
	pol, err := policy.ParsePolicy(`{"defaultAction":"allow"}`)
	require.NoError(t, err)
	for st, ip := range map[subject.Subject]string{s: "10.0.0.5", b: "10.0.0.6"} {
		require.NoError(t, a.ApplyDenyFirst(ctx, st, testSlot("slot", ip)))
		require.NoError(t, a.ApplyPolicy(ctx, st, pol))
	}
	require.Nil(t, a.DNSReplyPermit(s, other.IP))
	old := a.DNSReplyPermit(s, att.IP)
	require.NotNil(t, old)
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
	go func() { done <- old(func() { close(started); <-release }) }()
	<-started
	gates := make(chan *PolicyCutover, 1)
	errs := make(chan error, 1)
	go func() {
		g, err := a.BeginPolicyCutover(ctx, s)
		errs <- err
		gates <- g
	}()
	require.Eventually(t, func() bool { return a.DNSReplyPermit(s, att.IP) == nil }, time.Second, time.Millisecond)
	select {
	case <-gates:
		t.Fatal("gate confirmed before reply drained")
	default:
	}
	require.True(t, a.DNSReplyPermit(b, other.IP)(func() {}))
	close(release)
	require.True(t, <-done)
	g := <-gates
	require.NoError(t, <-errs)
	require.False(t, old(func() { t.Fatal("stale DNS epoch") }))
	require.ErrorIs(t, a.AddResolvedIPs(ctx, s, "example.com", []nftables.ResolvedIP{{Addr: netip.MustParseAddr("192.0.2.1")}}), ErrLeaseRejected)
	require.NoError(t, a.ApplyPolicyAtCutover(ctx, s, pol, g))
	require.Nil(t, a.DNSReplyPermit(s, att.IP))
	require.NoError(t, a.EndPolicyCutover(ctx, g))
	require.True(t, a.DNSReplyPermit(s, att.IP)(func() {}))
	require.False(t, old(func() { t.Fatal("expired permit after release") }))
	require.Error(t, a.EndPolicyCutover(ctx, g))
	g, err = a.BeginPolicyCutover(ctx, s)
	require.NoError(t, err)
	require.NoError(t, a.ApplyDenyFirst(ctx, s, att))
	require.Error(t, a.EndPolicyCutover(ctx, g), "same IP reset must own a new gate")
	require.Nil(t, a.DNSReplyPermit(s, att.IP))
	before := len(r.scripts)
	require.Error(t, a.ApplyPolicyAtCutover(ctx, s, pol, g))
	require.Error(t, a.ApplyPolicy(ctx, s, pol))
	require.Len(t, r.scripts, before)
	require.Nil(t, a.DNSReplyPermit(s, att.IP))
	require.NoError(t, a.ApplyPolicyAtCutover(ctx, s, pol, a.ReadyPolicyCutover(s)))
	newPermit := a.DNSReplyPermit(s, att.IP)
	require.NotNil(t, newPermit)
	require.NoError(t, a.Remove(ctx, s))
	require.False(t, newPermit(func() { t.Fatal("removed registration") }))
}

func TestSubjectCutoverAmbiguityAndRebuild(t *testing.T) {
	r := &fakeRunner{}
	a := NewApplier(r.Run, Options{SubjectCutover: true, MitmRedirectPort: 18081})
	ctx := context.Background()
	s := subject.FromSandboxUID("subject")
	att := testSlot("slot", "2001:db8::42")
	require.NoError(t, a.ApplyDenyFirst(ctx, s, att))
	require.NoError(t, a.ApplyPolicy(ctx, s, policy.DefaultDenyPolicy()))
	r.fail = func(string) error { return errors.New("result unknown") }
	g, err := a.BeginPolicyCutover(ctx, s)
	require.Error(t, err)
	require.Nil(t, g)
	require.Nil(t, a.DNSReplyPermit(s, att.IP))
	r.fail = nil
	require.NoError(t, a.ApplyAlwaysRulesReload(ctx, nil, map[subject.Subject]*policy.NetworkPolicy{s: policy.DefaultDenyPolicy()}))
	require.Contains(t, r.last(), "cutover_v6 { 2001:db8::42 }")
	g, err = a.BeginPolicyCutover(ctx, s)
	require.NoError(t, err)
	r.fail = func(string) error { return errors.New("result unknown") }
	require.Error(t, a.EndPolicyCutover(ctx, g))
	require.Nil(t, a.DNSReplyPermit(s, att.IP))
	r.fail = nil
	require.NoError(t, a.EndPolicyCutover(ctx, g))
}

func TestOverlayReleaseUnknownRequiresReconfirmation(t *testing.T) {
	r := &fakeRunner{}
	a := NewApplier(r.Run, Options{SubjectCutover: true, MitmRedirectPort: 18081})
	ctx := context.Background()
	s := subject.FromSandboxUID("subject")
	att := testSlot("slot", "10.0.0.5")
	require.NoError(t, a.ApplyDenyFirst(ctx, s, att))
	require.NoError(t, a.ApplyPolicy(ctx, s, policy.DefaultDenyPolicy()))
	gate, err := a.BeginPolicyCutover(ctx, s)
	require.NoError(t, err)
	gates := map[subject.Subject]*PolicyCutover{s: gate}
	r.fail = func(string) error { return errors.New("unconfirmed kernel result") }
	require.Error(t, a.ReleaseOverlayCutovers(ctx, gates))
	require.Contains(t, r.last(), "add element inet opensandbox-fast-sandbox cutover_v4 { 10.0.0.5 }")
	require.NotContains(t, r.last(), "delete element")
	require.Nil(t, a.DNSReplyPermit(s, att.IP))
	r.fail = nil
	require.Error(t, a.ReleaseOverlayCutovers(ctx, gates))
	again, err := a.BeginPolicyCutover(ctx, s)
	require.NoError(t, err)
	require.Same(t, gate, again)
	require.NoError(t, a.ReleaseOverlayCutovers(ctx, gates))
	require.NotNil(t, a.DNSReplyPermit(s, att.IP))
}
