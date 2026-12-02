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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/mitmproxy"
	"github.com/alibaba/opensandbox/egress/pkg/revision"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// Observe only GOAWAY bounds on the decrypted test client; the regular H2
// client processes all frames, including flow control and stream cancellation.
type testSubjectH2Peer struct {
	net.Conn
	input  bytes.Buffer
	goaway chan uint32
}

func (p *testSubjectH2Peer) Read(buf []byte) (int, error) {
	n, err := p.Conn.Read(buf)
	p.input.Write(buf[:n])
	for p.input.Len() >= 9 {
		b := p.input.Bytes()
		length := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if len(b) < 9+length {
			break
		}
		if b[3] == byte(http2.FrameGoAway) && length >= 8 {
			select {
			case p.goaway <- binary.BigEndian.Uint32(b[9:13]) & 0x7fffffff:
			default:
			}
		}
		p.input.Next(9 + length)
	}
	return n, err
}

func TestFastSandboxPrivateSubjectH2Namespace(t *testing.T) {
	if os.Getenv("OPENSANDBOX_TEST_SUBJECT_H2_NETNS") != "1" {
		t.Skip("requires a disposable NET_ADMIN network namespace and pinned mitmdump")
	}
	command := func(name string, args ...string) {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		require.NoError(t, err, "%s %s", name, out)
	}
	const originIP = "192.0.2.22"
	command("ip", "addr", "add", originIP+"/32", "dev", "lo")
	t.Cleanup(func() { command("ip", "addr", "del", originIP+"/32", "dev", "lo") })
	table := fmt.Sprintf("osb_h2_%d", os.Getpid())
	command("nft", "add", "table", "ip", table)
	t.Cleanup(func() { command("nft", "delete", "table", "ip", table) })
	command("nft", "add", "chain", "ip", table, "out", "{ type nat hook output priority -100; }")
	holding := make(chan struct{}, 2)
	release := make(chan struct{}, 2)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			holding <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		switch r.Header.Get("Authorization") {
		case "Bearer value-a":
			_, _ = io.WriteString(w, "a")
		case "Bearer value-b":
			_, _ = io.WriteString(w, "b")
		case "Bearer value-c":
			_, _ = io.WriteString(w, "c")
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	require.NoError(t, up.Listener.Close())
	origin, err := net.Listen("tcp", originIP+":443")
	require.NoError(t, err)
	up.Listener = origin
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	ca := filepath.Join(t.TempDir(), "origin-ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}), 0600))
	t.Setenv(constants.EnvMitmproxyUpstreamExtraCA, ca)
	port, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listen := port.Addr().(*net.TCPAddr).Port
	require.NoError(t, port.Close())
	for _, src := range []string{"127.0.0.2", "127.0.0.3"} {
		command("nft", "add", "rule", "ip", table, "out", "ip", "saddr", src, "ip", "daddr", originIP, "tcp", "dport", "443", "dnat", "to", fmt.Sprintf("127.0.0.1:%d", listen))
	}
	s, _, _ := fastSandboxTestServer(t)
	o := subjectTestOwner(t)
	o.cfg.tlsAdmission, o.cfg.subjectH2Streams, o.cfg.processH2Streams = true, 4, 6
	o.stop = func(r *mitmproxy.Running) { mitmproxy.GracefulShutdown(r, time.Second) }
	caller, err := user.Current()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child, err := o.launch(ctx, mitmproxy.Config{ListenPort: listen, ListenHost: "127.0.0.1", UserName: caller.Username}, mitmproxy.Launch)
	require.NoError(t, err)
	o.attach(s, child)
	t.Cleanup(func() { o.stopDrain(); o.stop(child); require.NoError(t, o.close(child)) })
	reg := func(uid, src string) {
		require.Equal(t, 200, doAction(t, s, bindBody(t, uid, src, uid, "att", 1, vaultAllowPolicy())).Code)
		waitReadiness(t, s, uid, uid, "att")
		require.Equal(t, 201, doVault(t, s, http.MethodPost, uid, strings.Replace(vaultCredential(), "sekret", "value-"+uid, 1), "").Code)
	}
	handoff := o.sessions[child].handoff
	require.ErrorIs(t, revision.ConfirmSubjectH2(ctx, handoff.SocketPath, handoff.SessionToken, handoff.ControlGeneration, 3, 6), revision.ErrTransportRejected)
	reg("a", "127.0.0.2")
	require.ErrorIs(t, revision.ConfirmSubjectH2(ctx, handoff.SocketPath, handoff.SessionToken, handoff.ControlGeneration, 4, 6), revision.ErrTransportRejected)
	reg("b", "127.0.0.3")
	roots := x509.NewCertPool()
	publicCA, err := os.ReadFile(filepath.Join(caller.HomeDir, ".mitmproxy", "mitmproxy-ca-cert.pem"))
	require.NoError(t, err)
	require.True(t, roots.AppendCertsFromPEM(publicCA))
	connect := func(src string) (*http2.ClientConn, <-chan uint32) {
		raw, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}).Dial("tcp", originIP+":443")
		require.NoError(t, err)
		tlsConn := tls.Client(raw, &tls.Config{ServerName: "api.example.com", RootCAs: roots, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
		require.NoError(t, tlsConn.HandshakeContext(ctx))
		require.Equal(t, "h2", tlsConn.ConnectionState().NegotiatedProtocol)
		peer := &testSubjectH2Peer{Conn: tlsConn, goaway: make(chan uint32, 4)}
		cc, err := (&http2.Transport{}).NewClientConn(peer)
		require.NoError(t, err)
		t.Cleanup(func() { _ = cc.Close() })
		return cc, peer.goaway
	}
	call := func(ctx context.Context, cc *http2.ClientConn, path string) (string, error) {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com"+path, nil)
		if err != nil {
			return "", err
		}
		res, err := cc.RoundTrip(r)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		return string(body), err
	}
	a, goaway := connect("127.0.0.2")
	b, _ := connect("127.0.0.3")
	value, err := call(ctx, a, "/first")
	require.NoError(t, err)
	require.Equal(t, "a", value)
	value, err = call(ctx, b, "/first")
	require.NoError(t, err)
	require.Equal(t, "b", value)
	ended := make(chan string, 1)
	go func() { v, _ := call(ctx, a, "/hold"); ended <- v }()
	select {
	case <-holding:
	case <-ctx.Done():
		t.Fatal("old stream never reached origin")
	}
	require.Equal(t, 204, doVault(t, s, http.MethodDelete, "a", "", "").Code)
	select {
	case last := <-goaway:
		require.Equal(t, uint32(3), last)
	case <-ctx.Done():
		t.Fatal("GOAWAY missing")
	}
	value, err = call(ctx, b, "/sibling")
	require.NoError(t, err)
	require.Equal(t, "b", value)
	release <- struct{}{}
	select {
	case old := <-ended:
		require.Equal(t, "a", old)
	case <-ctx.Done():
		t.Fatal("old stream did not finish")
	}
	requestCtx, stop := context.WithCancel(ctx)
	completed := make(chan error, 1)
	go func() { _, e := call(requestCtx, b, "/hold"); completed <- e }()
	select {
	case <-holding:
	case <-ctx.Done():
		t.Fatal("cancelable stream never reached origin")
	}
	stop()
	select {
	case e := <-completed:
		require.Error(t, e)
	case <-ctx.Done():
		t.Fatal("cancel did not return")
	}
	value, err = call(ctx, b, "/after-cancel")
	require.NoError(t, err)
	require.Equal(t, "b", value)
	require.Equal(t, 200, doAction(t, s, removeBody(t, "b", "b", "att")).Code)
	waitSubjectKnown(t, &o.sessions[child].handoff, lifecycleTarget(t, "b", "b", "att"), false)
	reg("c", "127.0.0.3")
	_, err = call(ctx, b, "/retired")
	require.Error(t, err)
	c, _ := connect("127.0.0.3")
	value, err = call(ctx, c, "/successor")
	require.NoError(t, err)
	require.Equal(t, "c", value)
}
