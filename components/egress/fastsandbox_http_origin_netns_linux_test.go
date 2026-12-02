//go:build linux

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
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/credentialvault"
	"github.com/alibaba/opensandbox/egress/pkg/dnsproxy"
	"github.com/alibaba/opensandbox/egress/pkg/fastsandboxnft"
	"github.com/alibaba/opensandbox/egress/pkg/mitmproxy"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/revisionruntime"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Opt in only in a disposable network namespace with NET_ADMIN, bundled addon
// paths and mitmdump 11.0.2. All traffic stays on its loopback interface.
func TestFastSandboxExplicitHTTPTransparentNamespace(t *testing.T) {
	if os.Getenv("OPENSANDBOX_TEST_HTTP_ORIGIN_NETNS") != "1" {
		t.Skip("requires an isolated NET_ADMIN network namespace")
	}
	requireLoopbackTestNamespace(t)
	command := func(name string, args ...string) {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		require.NoError(t, err, "%s %s", name, out)
	}
	const ip = "192.0.2.19"
	const source = "127.0.0.2"
	command("ip", "addr", "add", ip+"/32", "dev", "lo")
	t.Cleanup(func() { command("ip", "addr", "del", ip+"/32", "dev", "lo") })
	table := fmt.Sprintf("osb_http_%d", os.Getpid())
	command("nft", "add", "table", "ip", table)
	t.Cleanup(func() { command("nft", "delete", "table", "ip", table) })
	command("nft", "add", "chain", "ip", table, "out", "{ type nat hook output priority -100; }")
	origin, err := net.Listen("tcp", ip+":80")
	require.NoError(t, err)
	// Return only classifications of synthetic fixture values.
	upstream := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := "ordinary"
		switch r.Header.Get("Authorization") {
		case "Bearer sekret":
			status = "first"
		case "Bearer rotated":
			status = "second"
		}
		if r.URL.Path == "/substitution" {
			status = "ordinary"
			if r.URL.Query().Get("value") == "sekret" {
				status = "substituted"
			}
		}
		_, _ = io.WriteString(w, status)
	})}
	go func() { _ = upstream.Serve(origin) }()
	t.Cleanup(func() { _ = upstream.Close() })
	port, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listen := port.Addr().(*net.TCPAddr).Port
	require.NoError(t, port.Close())
	command("nft", "add", "rule", "ip", table, "out", "ip", "saddr", source, "ip", "daddr", ip,
		"tcp", "dport", "80", "dnat", "to", fmt.Sprintf("127.0.0.1:%d", listen))
	s, _, _ := fastSandboxTestServer(t)
	s.nft = fastsandboxnft.NewApplier((&policyPortNFTRunner{}).run, fastsandboxnft.Options{SubjectCutover: true, MitmRedirectPort: listen})
	initialOverlay(s)
	path := startOriginTestSocket(t, s)
	t.Setenv(constants.EnvCredentialProxySocket, path)
	o := subjectTestOwner(t)
	o.cfg.tlsAdmission = true
	o.stop = func(r *mitmproxy.Running) { mitmproxy.GracefulShutdown(r, time.Second) }
	caller, err := user.Current()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	child, err := o.launch(ctx, mitmproxy.Config{ListenPort: listen, ListenHost: "0.0.0.0", UserName: caller.Username}, mitmproxy.Launch)
	require.NoError(t, err)
	o.attach(s, child)
	// The Fast Sandbox gateway listener is IPv4-only. Production does not
	// install the Classic sidecar's second transparent listener on ::1.
	probe, err := net.DialTimeout("tcp6", net.JoinHostPort("::1", strconv.Itoa(listen)), 150*time.Millisecond)
	if probe != nil {
		probe.Close()
	}
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
	t.Cleanup(func() { o.stopDrain(); o.stop(child); require.NoError(t, o.close(child)) })
	require.Equal(t, 200, doAction(t, s, bindBody(t, testUID, source, testFenceR, testFenceA, 1, vaultAllowPolicy())).Code)
	waitReadiness(t, s, testUID, testFenceR, testFenceA)
	explicit := func(body string) string {
		body = strings.Replace(body, `"hosts":`, `"schemes":["http"],"hosts":`, 1)
		return strings.Replace(body, `"bindings":[`, `"bindings":[{"name":"query","match":{"hosts":["api.example.com"],"schemes":["http"],"methods":["GET"],"paths":["/substitution"]},"auth":{"type":"passthrough","substitutions":[{"credential":"tok","placeholder":"__placeholder__","in":["query"]}]}},`, 1)
	}
	require.Equal(t, 201, doVault(t, s, http.MethodPost, testUID, explicit(vaultCredential()), "").Code)
	dnsAddr := startOriginTestDNS(t, s, subject.FromSandboxUID(testUID))
	lookup := func() {
		dial := dns.Client{Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}}}
		res, _, err := dial.Exchange(new(dns.Msg).SetQuestion("api.example.com.", dns.TypeA), dnsAddr)
		require.NoError(t, err)
		require.Equal(t, dns.RcodeSuccess, res.Rcode)
		require.Len(t, res.Answer, 1)
	}
	connect := func() net.Conn {
		conn, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}, Timeout: time.Second}).Dial("tcp", ip+":80")
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		require.NoError(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
		return conn
	}
	request := func(conn net.Conn, target, host string) string {
		_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, host)
		if err != nil {
			return "closed"
		}
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return "closed"
		}
		defer res.Body.Close()
		payload, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return string(payload)
	}
	old := connect()
	require.Equal(t, "ordinary", request(old, "/", "unbound.example"))
	lookup()
	require.Equal(t, "closed", request(old, "/", "api.example.com"), "DNS arrived after this transport was accepted")
	bound := connect()
	require.Equal(t, "first", request(bound, "/", "api.example.com"))
	require.Equal(t, "substituted", request(bound, "/substitution?value=__placeholder__", "api.example.com"))
	require.Equal(t, "ordinary", request(bound, "/", "unbound.example"))
	require.Equal(t, "first", request(bound, "http://api.example.com:80/resource", "api.example.com"))
	require.Equal(t, "ordinary", request(bound, "http://other.example/resource", "api.example.com"))
	replacement := strings.Replace(explicit(vaultPut("1")), "sekret", "rotated", 1)
	replacement = strings.TrimSuffix(replacement, "}") + `,"callerSuppliedExpectedRevision":true}`
	require.Equal(t, 200, doVault(t, s, http.MethodPut, testUID, replacement, "").Code)
	require.Equal(t, "ordinary", request(bound, "/", "api.example.com"))
	lookup()
	fresh := connect()
	require.Equal(t, "second", request(fresh, "/", "api.example.com"))
	// A changed operator generation invalidates the accepted transport's
	// DNS evidence. Recheck the actual upstream header on new connections.
	rule, err := policy.ParseValidatedEgressRule("allow", "operator.example")
	require.NoError(t, err)
	require.NoError(t, s.applyAlwaysOverlay(nil, []policy.EgressRule{rule}))
	require.Contains(t, []string{"ordinary", "closed"}, request(fresh, "/", "api.example.com"))
	lookup()
	fresh = connect()
	require.Equal(t, "second", request(fresh, "/", "api.example.com"))
	require.NoError(t, s.applyAlwaysOverlay(nil, nil))
	require.Contains(t, []string{"ordinary", "closed"}, request(fresh, "/", "api.example.com"))
	lookup()
	fresh = connect()
	require.Equal(t, "second", request(fresh, "/", "api.example.com"))
	require.Equal(t, 200, doAction(t, s, removeBody(t, testUID, testFenceR, testFenceA)).Code)
	require.Contains(t, []string{"ordinary", "closed"}, request(fresh, "/", "api.example.com"))
	waitSubjectKnown(t, &o.sessions[child].handoff, lifecycleTarget(t, testUID, testFenceR, testFenceA), false)
	require.Equal(t, "closed", request(bound, "/", "api.example.com"))
}

// Exercise the bundled Linux original-destination ABI through a production
// Classic listener, receiver, private origin check and upstream HTTP server.
func TestClassicHTTPOriginDualStackNamespace(t *testing.T) {
	if os.Getenv("OPENSANDBOX_TEST_HTTP_ORIGIN_NETNS") != "1" {
		t.Skip("requires an isolated dual-stack NET_ADMIN network namespace and bundled mitmdump")
	}
	requireLoopbackTestNamespace(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func(cmd string, args ...string) {
		t.Helper()
		out, err := exec.Command(cmd, args...).CombinedOutput()
		require.NoError(t, err, "%s", out)
	}
	s := revisionIntegrationServer(t)
	revisionIntegrationInitRecovery(t, s)
	dir, err := os.MkdirTemp("", "osb-origin-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	path := filepath.Join(dir, "active.sock")
	t.Setenv(constants.EnvCredentialProxySocket, path)
	_, stop, err := credentialvault.StartActiveSocketServerWithOrigins(s.handleCredentialVaultActive, nil, privateHTTPOriginHandler(s.permitsHTTPOrigin), path, -1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, stop(context.Background())) })
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	account, err := user.Current()
	require.NoError(t, err)
	owner := &revisionLaunchOwner{
		config:     revisionruntime.ProcessSessionConfig{ParentDir: dir, UID: os.Getuid(), GID: os.Getgid(), SubjectGeneration: "dual-stack", MaxSnapshotBytes: 65536, LiveAdmission: true, TLSCapacity: 8, RequestCapacity: 8, DrainTimeoutSeconds: 1},
		newSession: newRevisionProcessSession, snapshot: s.captureRevisionBootstrap,
		stop: func(r *mitmproxy.Running) { mitmproxy.GracefulShutdown(r, time.Second) },
	}
	result, err := owner.launch(ctx, mitmproxy.Config{ListenPort: port, UserName: account.Username}, mitmproxy.Launch)
	require.NoError(t, err)
	t.Cleanup(func() { owner.stop(result.running); require.NoError(t, result.session.Close()) })
	s.mitmGate.SetReady(true)
	m := &mitmTransparent{running: result.running, revisionSession: result.session, revisionOwner: owner, currentGen: 1}
	s.setRevisionMitm(m)
	req := integrationVaultRequest("fixture-value")
	req.Bindings[0].Match.Schemes = []string{"http"}
	_, err = s.mutateRevisionVault(ctx, m, func(store *credentialvault.Store, pol *policy.NetworkPolicy) (*credentialvault.MutationCandidate, error) {
		return store.PrepareCreate(req, pol)
	})
	require.NoError(t, err)
	dnsAddr := startOriginDNSProxy(t, policyCandidateInputs(t).user, func(proxy *dnsproxy.Proxy) { proxy.SetSidecarOrigins(s.originsForDNS) })
	_, dnsPort, err := net.SplitHostPort(dnsAddr)
	require.NoError(t, err)
	for _, tc := range []struct {
		family, src, dst, loopback, prefix string
		qtype                              uint16
	}{
		{"ip", "127.0.0.2", "192.0.2.19", "127.0.0.1", "/32", dns.TypeA},
		{"ip6", "2001:db8::2", "2001:db8::19", "::1", "/128", dns.TypeAAAA},
	} {
		t.Run(tc.family, func(t *testing.T) {
			run("ip", "addr", "add", tc.dst+tc.prefix, "dev", "lo")
			t.Cleanup(func() { run("ip", "addr", "del", tc.dst+tc.prefix, "dev", "lo") })
			if tc.family == "ip6" {
				run("ip", "-6", "addr", "add", tc.src+tc.prefix, "dev", "lo", "nodad")
				t.Cleanup(func() { run("ip", "-6", "addr", "del", tc.src+tc.prefix, "dev", "lo") })
			}
			table := fmt.Sprintf("osb_http_%d", os.Getpid())
			run("nft", "add", "table", tc.family, table)
			t.Cleanup(func() { run("nft", "delete", "table", tc.family, table) })
			run("nft", "add", "chain", tc.family, table, "out", "{ type nat hook output priority -100; }")
			run("nft", "add", "rule", tc.family, table, "out", tc.family, "saddr", tc.src, tc.family, "daddr", tc.dst, "tcp", "dport", "80", "dnat", "to", net.JoinHostPort(tc.loopback, strconv.Itoa(port)))
			origin, err := net.Listen("tcp", net.JoinHostPort(tc.dst, "80"))
			require.NoError(t, err)
			up := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-API-Key") == "fixture-value" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.WriteHeader(http.StatusOK)
			})}
			go func() { _ = up.Serve(origin) }()
			t.Cleanup(func() { _ = up.Close() })
			call := func(host string) int {
				t.Helper()
				dial := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(tc.src)}}
				c, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(tc.dst, "80"))
				require.NoError(t, err)
				defer c.Close()
				require.NoError(t, c.SetDeadline(time.Now().Add(3*time.Second)))
				_, err = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
				require.NoError(t, err)
				response, err := http.ReadResponse(bufio.NewReader(c), nil)
				require.NoError(t, err)
				defer response.Body.Close()
				return response.StatusCode
			}
			require.Equal(t, http.StatusOK, call("unbound.example"))
			require.Equal(t, http.StatusForbidden, call("api.example.com"))
			reply, _, err := new(dns.Client).Exchange(new(dns.Msg).SetQuestion("api.example.com.", tc.qtype), net.JoinHostPort(tc.loopback, dnsPort))
			require.NoError(t, err)
			require.Equal(t, dns.RcodeSuccess, reply.Rcode)
			require.Len(t, reply.Answer, 1)
			require.Equal(t, http.StatusNoContent, call("api.example.com"))
		})
	}
}
