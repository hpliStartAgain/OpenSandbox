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

package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/dnsproxy"
	"github.com/alibaba/opensandbox/egress/pkg/fastsandboxnft"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestFastSandboxHTTPOriginsPolicyMutationRevokesPin(t *testing.T) {
	for _, mutation := range []string{http.MethodPut, http.MethodDelete, "null binding"} {
		t.Run(mutation, func(t *testing.T) {
			s, reg, _ := fastSandboxTestServer(t)
			mutationPersistence(t, s)
			s.nft = fastsandboxnft.NewApplier((&policyPortNFTRunner{}).run, fastsandboxnft.Options{SubjectCutover: true, MitmRedirectPort: 18081})
			if mutation == http.MethodDelete {
				// The retained Vault must remain valid after removing the user policy.
				rule, err := policy.ParseValidatedEgressRule("allow", "api.example.com")
				require.NoError(t, err)
				require.NoError(t, s.applyAlwaysOverlay(nil, []policy.EgressRule{rule}))
			}
			s.startSubjectDrainWithTLSAdmission(true)
			t.Cleanup(func() { s.subjectDrain.cancel(); <-s.subjectDrain.done })
			h := readinessReceiver(t, s)
			subj := subject.FromSandboxUID(testUID)
			source := netip.MustParseAddr("127.0.0.1")
			require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, source.String(), testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
			waitReadiness(t, s, testUID, testFenceR, testFenceA)
			body := strings.Replace(vaultCredential(), `"hosts":`, `"schemes":["http"],"hosts":`, 1)
			require.Equal(t, 201, doVault(t, s, http.MethodPost, testUID, body, "").Code)
			checkMutationInstalled(t, s, h, testUID, testFenceR, testFenceA)
			scope := s.httpOriginsForDNS(subj, source, reg.EffectivePolicy(subj))
			require.NotNil(t, scope)
			proxy := startOriginTestDNS(t, s, subj)
			host := "api.example.com"
			dest := netip.MustParseAddrPort("192.0.2.19:80")
			resp, _, err := new(dns.Client).Exchange(new(dns.Msg).SetQuestion(host+".", dns.TypeA), proxy)
			require.NoError(t, err)
			require.Len(t, resp.Answer, 1)
			var pin dnsproxy.HTTPDestination
			require.Eventually(t, func() bool {
				pin = scope.Pin(dest)
				return scope.Allows(pin, host)
			}, time.Second, 5*time.Millisecond)
			switch mutation {
			case http.MethodPut:
				require.Equal(t, 200, doPolicy(t, s, mutation, testUID, policyPutDoc(*vaultAllowPolicy(), 0, false, false), "").Code)
			case http.MethodDelete:
				require.Equal(t, 204, doPolicy(t, s, mutation, testUID, "", "").Code)
			default:
				require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, source.String(), testFenceR, testFenceA, 2, nil)).Code)
				require.Nil(t, reg.EffectivePolicy(subj))
			}
			require.False(t, scope.Allows(pin, host))
			require.False(t, scope.Allows(scope.Pin(dest), host))
		})
	}
}

func TestFastSandboxHTTPOriginsAcrossRegisteredOverlay(t *testing.T) {
	s, nft, wire := policyPublicationServer(t, "internal_error")
	initialOverlay(s)
	const host = "api.example.com"
	source := netip.MustParseAddr("127.0.0.1")
	dest := netip.MustParseAddrPort("192.0.2.19:80")
	subj := subject.FromSandboxUID(testUID)
	bindPublicationSubject(t, s, testUID, source.String(), true)
	current := func() *dnsproxy.HTTPOrigins {
		return s.httpOriginsForDNS(subj, source, s.reg.EffectivePolicy(subj))
	}
	explicit := func(body string) string {
		return strings.Replace(body, `"hosts":`, `"schemes":["http"],"hosts":`, 1)
	}
	proxy := startOriginTestDNS(t, s, subj)
	lookup := func(scope *dnsproxy.HTTPOrigins) dnsproxy.HTTPDestination {
		t.Helper()
		require.NotNil(t, scope)
		reply, _, err := new(dns.Client).Exchange(new(dns.Msg).SetQuestion(host+".", dns.TypeA), proxy)
		require.NoError(t, err)
		require.Equal(t, dns.RcodeSuccess, reply.Rcode)
		require.Len(t, reply.Answer, 1)
		var pin dnsproxy.HTTPDestination
		require.Eventually(t, func() bool {
			pin = scope.Pin(dest)
			return scope.Allows(pin, host)
		}, time.Second, time.Millisecond)
		return pin
	}

	require.Nil(t, current())
	require.Equal(t, 201, doVault(t, s, http.MethodPost, testUID, explicit(vaultCredential()), "").Code)
	first := current()
	pin := lookup(first)
	// A semantically identical empty configuration keeps the installed scope.
	require.NoError(t, s.applyAlwaysOverlay(nil, nil))
	require.Same(t, first, current())
	require.True(t, first.Allows(pin, host))
	rule, err := policy.ParseValidatedEgressRule("allow", "operator.example")
	require.NoError(t, err)
	applied := make(chan error, 1)
	go func() { applied <- s.applyAlwaysOverlay(nil, []policy.EgressRule{rule}) }()
	select {
	case <-wire.retryReached:
	case err := <-applied:
		t.Fatalf("overlay stopped before Prepare: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("overlay did not reach Prepare")
	}
	require.Nil(t, current())
	require.Nil(t, nft.DNSReplyPermit(subj, source))
	require.False(t, first.Allows(pin, host))
	close(wire.retryRelease)
	close(wire.release)
	require.NoError(t, <-applied)
	id := s.publishedOverlay
	checkOverlaySnapshot(t, s, testUID, id, 1, 1, 2)
	fresh := current()
	require.NotNil(t, fresh)
	require.NotSame(t, first, fresh)
	require.False(t, fresh.Allows(fresh.Pin(dest), host))
	pin = lookup(fresh)

	// An independent policy publication keeps the operator identity, while
	// requiring new evidence in its own effective-policy epoch.
	write := doPolicy(t, s, http.MethodPut, testUID, policyPutDoc(*vaultAllowPolicy(), 1, false, true), "")
	require.Equal(t, 200, write.Code, write.Body.String())
	checkOverlaySnapshot(t, s, testUID, id, 2, 1, 3)
	require.False(t, fresh.Allows(pin, host))
	afterPolicy := current()
	require.NotNil(t, afterPolicy)
	require.False(t, afterPolicy.Allows(afterPolicy.Pin(dest), host))
	pin = lookup(afterPolicy)

	// Removing the last explicit HTTP scheme and later restoring it must
	// never transfer a DNS observation between the retained Vault revisions.
	replace := strings.TrimSuffix(vaultPut("1"), "}") + `,"callerSuppliedExpectedRevision":true}`
	write = doVault(t, s, http.MethodPut, testUID, replace, "")
	require.Equal(t, 200, write.Code, write.Body.String())
	checkOverlaySnapshot(t, s, testUID, id, 2, 2, 3)
	require.Nil(t, current())
	require.False(t, afterPolicy.Allows(pin, host))
	replace = explicit(strings.TrimSuffix(vaultPut("2"), "}") + `,"callerSuppliedExpectedRevision":true}`)
	write = doVault(t, s, http.MethodPut, testUID, replace, "")
	require.Equal(t, 200, write.Code, write.Body.String())
	checkOverlaySnapshot(t, s, testUID, id, 2, 3, 3)
	afterVault := current()
	require.NotNil(t, afterVault)
	require.False(t, afterVault.Allows(afterVault.Pin(dest), host))
	pin = lookup(afterVault)

	// Returning from a populated operator configuration to the empty one
	// creates a distinct generation, despite restoring the startup digest.
	require.NoError(t, s.applyAlwaysOverlay(nil, nil))
	checkOverlaySnapshot(t, s, testUID, s.publishedOverlay, 2, 3, 4)
	require.EqualValues(t, 3, s.publishedOverlay.Generation)
	require.False(t, afterVault.Allows(pin, host))
	restored := current()
	require.NotNil(t, restored)
	require.False(t, restored.Allows(restored.Pin(dest), host))
	lookup(restored)
}

func startOriginTestDNS(t *testing.T, s *fastSandboxPolicyServer, subj subject.Subject) string {
	t.Helper()
	return startOriginDNSProxy(t, s.reg.EffectivePolicy(subj), func(proxy *dnsproxy.Proxy) {
		if nft, ok := s.nft.(*fastsandboxnft.Applier); ok {
			proxy.SetReplyPermit(func(remote netip.Addr) dnsproxy.ReplyPermit {
				return nft.DNSReplyPermit(subj, remote)
			})
		}
		proxy.SetQueryPolicySelector(func(remote netip.Addr) (*dnsproxy.QueryPolicy, string) {
			eff := s.reg.EffectivePolicy(subj)
			return &dnsproxy.QueryPolicy{Policy: eff, HTTPOrigins: s.httpOriginsForDNS(subj, remote, eff)}, ""
		})
	})
}

func startOriginDNSProxy(t *testing.T, eff *policy.NetworkPolicy, configure func(*dnsproxy.Proxy)) string {
	t.Helper()
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	answer4 := &dns.A{Hdr: dns.RR_Header{Name: "api.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.19")}
	answer6 := &dns.AAAA{Hdr: dns.RR_Header{Name: "api.example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::19")}
	ready := make(chan struct{})
	upstream := &dns.Server{PacketConn: up, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		switch q.Question[0].Qtype {
		case dns.TypeA:
			reply.Answer = []dns.RR{answer4}
		case dns.TypeAAAA:
			reply.Answer = []dns.RR{answer6}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = upstream.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = upstream.Shutdown() })
	t.Setenv(constants.EnvDNSUpstream, up.LocalAddr().String())
	port, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := port.Addr().String()
	require.NoError(t, port.Close())
	proxy, err := dnsproxy.New(eff, addr, nil, nil)
	require.NoError(t, err)
	configure(proxy)
	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, proxy.Start(ctx))
	t.Cleanup(func() { cancel(); _ = proxy.Shutdown() })
	return addr
}
