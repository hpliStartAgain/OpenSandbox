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
	"strings"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/fastsandboxnft"
	"github.com/alibaba/opensandbox/egress/pkg/mitmproxy"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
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
	child, err := o.launch(ctx, mitmproxy.Config{ListenPort: listen, ListenHost: "127.0.0.1", UserName: caller.Username}, mitmproxy.Launch)
	require.NoError(t, err)
	o.attach(s, child)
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
