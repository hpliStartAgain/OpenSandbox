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
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/constants"
	"github.com/alibaba/opensandbox/egress/pkg/mitmproxy"
	"github.com/alibaba/opensandbox/egress/pkg/revision"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
)

// Record the raw response stream IDs and GOAWAY on each decrypted connection.
// The regular HTTP/2 client still processes every original byte.
type testSubjectH2Peer struct {
	net.Conn
	input   bytes.Buffer
	headers chan uint32
	goaway  chan *http2.GoAwayFrame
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
		raw := p.input.Next(9 + length)
		if raw[3] != byte(http2.FrameHeaders) && raw[3] != byte(http2.FrameGoAway) {
			continue
		}
		frame, parseErr := http2.NewFramer(nil, bytes.NewReader(raw)).ReadFrame()
		if parseErr != nil {
			return n, parseErr
		}
		switch f := frame.(type) {
		case *http2.HeadersFrame:
			select {
			case p.headers <- f.StreamID:
			default:
			}
		case *http2.GoAwayFrame:
			select {
			case p.goaway <- f:
			default:
			}
		}
	}
	return n, err
}

func requireLoopbackTestNamespace(t *testing.T) {
	t.Helper()
	// On a Linux host enter a new namespace with unshare --net. In a
	// Docker --network none fixture PID 1 is already in the test namespace.
	// Mount the daemon host's /proc/1/ns/net read-only to prove separation
	// without granting SYS_ADMIN to the test process.
	const hostMount = "/run/opensandbox-host-netns"
	ref, err := os.Open(hostMount)
	if os.IsNotExist(err) {
		ref, err = os.Open("/proc/1/ns/net")
	}
	require.NoError(t, err)
	defer ref.Close()
	kind, err := unix.IoctlRetInt(int(ref.Fd()), unix.NS_GET_NSTYPE)
	require.NoError(t, err, "expected a kernel network namespace reference")
	require.Equal(t, unix.CLONE_NEWNET, kind)
	if ref.Name() == hostMount {
		var fs unix.Statfs_t
		require.NoError(t, unix.Fstatfs(int(ref.Fd()), &fs))
		require.NotZero(t, fs.Flags&unix.ST_RDONLY, "mount the host namespace reference read-only")
	}
	host, err := ref.Stat()
	require.NoError(t, err)
	current, err := os.Stat("/proc/self/ns/net")
	require.NoError(t, err)
	require.False(t, os.SameFile(host, current), "enter a private netns or run Docker --network none --cap-add NET_ADMIN --mount type=bind,src=/proc/1/ns/net,dst=/run/opensandbox-host-netns,readonly")
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	require.Len(t, interfaces, 1, "the disposable fixture must have only loopback")
	require.Equal(t, "lo", interfaces[0].Name)
}

func TestFastSandboxPrivateSubjectH2Namespace(t *testing.T) {
	if os.Getenv("OPENSANDBOX_TEST_SUBJECT_H2_NETNS") != "1" {
		t.Skip("requires a disposable NET_ADMIN network namespace and pinned mitmdump")
	}
	requireLoopbackTestNamespace(t)
	command := func(name string, args ...string) {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		require.NoError(t, err, "%s %s", name, out)
	}
	command("ip", "link", "set", "lo", "up")
	const originIP = "192.0.2.22"
	command("ip", "addr", "add", originIP+"/32", "dev", "lo")
	t.Cleanup(func() { command("ip", "addr", "del", originIP+"/32", "dev", "lo") })
	table := fmt.Sprintf("osb_h2_%d", os.Getpid())
	command("nft", "add", "table", "ip", table)
	t.Cleanup(func() { command("nft", "delete", "table", "ip", table) })
	command("nft", "add", "chain", "ip", table, "out", "{ type nat hook output priority -100; }")
	holding := make(chan struct{}, 2)
	release := make(chan struct{}, 2)
	quotaHold := make(chan struct{}, 2)
	quotaRelease := make(chan struct{})
	var overLimit atomic.Int64
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/over-") {
			overLimit.Add(1)
		}
		if r.URL.Path == "/quota" {
			quotaHold <- struct{}{}
			select {
			case <-quotaRelease:
			case <-r.Context().Done():
				return
			}
		}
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
	receiverUID, receiverGID, receiverHome, err := mitmproxy.LookupUser(mitmproxy.RunAsUser)
	require.NoError(t, err)
	inputs, err := os.MkdirTemp("", "fsb-h2-inputs-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(inputs)) })
	require.NoError(t, os.Chown(inputs, int(receiverUID), int(receiverGID)))
	ca := filepath.Join(inputs, "origin-ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}), 0644))
	t.Setenv(constants.EnvMitmproxyUpstreamExtraCA, ca)
	port, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listen := port.Addr().(*net.TCPAddr).Port
	require.NoError(t, port.Close())
	for _, src := range []string{"127.0.0.2", "127.0.0.3", "127.0.0.4"} {
		command("nft", "add", "rule", "ip", table, "out", "ip", "saddr", src, "ip", "daddr", originIP, "tcp", "dport", "443", "dnat", "to", fmt.Sprintf("127.0.0.1:%d", listen))
	}
	s, _, _ := fastSandboxTestServer(t)
	parent, err := os.MkdirTemp("", "fsb-h2-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(parent)) })
	o, err := newFastSandboxSubjectLaunchOwner(fastSandboxInterceptionMode{installReceiver: true, credentialBound: true}, parent, int(receiverUID), int(receiverGID))
	require.NoError(t, err)
	if !fastSandboxPrivateH2Fixture {
		require.Zero(t, o.cfg.subjectH2Streams)
		require.Zero(t, o.cfg.processH2Streams)
		// An ordinary build can exercise the private receiver only in this test.
		o.cfg.subjectH2Streams, o.cfg.processH2Streams = 2, 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// A private process signal injects an uncertain transport report on a real
	// captured adapter. Only this disposable child loads the test addon.
	probe := filepath.Join(inputs, "subject_fault.py")
	const addon = `import asyncio
import signal
from pathlib import Path
import subject_admission

adapter = None

def response(flow):
    global adapter
    if flow.client_conn.peername[0] == "127.0.0.3":
        adapter = subject_admission.runtime().h2_for(flow.client_conn)

def running():
    def report():
        subject_admission.runtime()._block_h2_cleanup(adapter)
        Path(__file__).with_suffix(".observed").touch()
    asyncio.get_running_loop().add_signal_handler(signal.SIGUSR1, report)
`
	require.NoError(t, os.WriteFile(probe, []byte(addon), 0644))
	exited := make(chan error, 1)
	cfg := mitmproxy.Config{ListenPort: listen, ListenHost: "127.0.0.1", UserName: mitmproxy.RunAsUser}
	firstCfg := cfg
	firstCfg.ScriptPaths = []string{probe}
	firstCfg.OnExit = func(err error) { exited <- err }
	child, err := o.launch(ctx, firstCfg, mitmproxy.Launch)
	require.NoError(t, err)
	o.attach(s, child)
	t.Cleanup(func() { o.stopDrain(); o.stop(child); require.NoError(t, o.close(child)) })
	reg := func(uid, src string) {
		require.Equal(t, 200, doAction(t, s, bindBody(t, uid, src, uid, "att", 1, vaultAllowPolicy())).Code)
		waitReadiness(t, s, uid, uid, "att")
		require.Equal(t, 201, doVault(t, s, http.MethodPost, uid, strings.Replace(vaultCredential(), "sekret", "value-"+uid, 1), "").Code)
	}
	handoff := o.sessions[child].handoff
	require.ErrorIs(t, revision.ConfirmSubjectH2(ctx, handoff.SocketPath, handoff.SessionToken, handoff.ControlGeneration, 2, 4), revision.ErrTransportRejected)
	reg("a", "127.0.0.2")
	require.ErrorIs(t, revision.ConfirmSubjectH2(ctx, handoff.SocketPath, handoff.SessionToken, handoff.ControlGeneration, 2, 3), revision.ErrTransportRejected)
	reg("b", "127.0.0.3")
	reg("d", "127.0.0.4")
	roots := x509.NewCertPool()
	publicCA, err := os.ReadFile(filepath.Join(receiverHome, ".mitmproxy", "mitmproxy-ca-cert.pem"))
	require.NoError(t, err)
	require.True(t, roots.AppendCertsFromPEM(publicCA))
	connect := func(src string) (*http2.ClientConn, *testSubjectH2Peer) {
		raw, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}).Dial("tcp", originIP+":443")
		require.NoError(t, err)
		tlsConn := tls.Client(raw, &tls.Config{ServerName: "api.example.com", RootCAs: roots, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
		require.NoError(t, tlsConn.HandshakeContext(ctx))
		require.Equal(t, "h2", tlsConn.ConnectionState().NegotiatedProtocol)
		peer := &testSubjectH2Peer{Conn: tlsConn, headers: make(chan uint32, 16), goaway: make(chan *http2.GoAwayFrame, 4)}
		cc, err := (&http2.Transport{}).NewClientConn(peer)
		require.NoError(t, err)
		t.Cleanup(func() { _ = cc.Close() })
		return cc, peer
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
	assertResponseStream := func(peer *testSubjectH2Peer, want uint32) {
		t.Helper()
		select {
		case got := <-peer.headers:
			require.Equal(t, want, got)
		case <-ctx.Done():
			t.Fatal("missing HTTP/2 response HEADERS")
		}
	}
	a, wireA := connect("127.0.0.2")
	b, wireB := connect("127.0.0.3")
	value, err := call(ctx, a, "/first")
	require.NoError(t, err)
	require.Equal(t, "a", value)
	assertResponseStream(wireA, 1)
	value, err = call(ctx, b, "/first")
	require.NoError(t, err)
	require.Equal(t, "b", value)
	assertResponseStream(wireB, 1)
	ended := make(chan string, 1)
	go func() { v, _ := call(ctx, a, "/hold"); ended <- v }()
	select {
	case <-holding:
	case <-ctx.Done():
		t.Fatal("old stream never reached origin")
	}
	// The live A stream plus independent A and B streams fill process capacity.
	type outcome struct {
		value string
		err   error
	}
	quotaDone := make(chan outcome, 2)
	holdQuota := func(src string) {
		t.Helper()
		peer, _ := connect(src)
		go func() { value, err := call(ctx, peer, "/quota"); quotaDone <- outcome{value, err} }()
		select {
		case <-quotaHold:
		case <-ctx.Done():
			t.Fatal("budgeted request never reached the origin")
		}
	}
	// A exhausts its own limit while the third process slot is free for B.
	holdQuota("127.0.0.2")
	overflow, _ := connect("127.0.0.2")
	_, err = call(ctx, overflow, "/over-subject-limit")
	require.Error(t, err)
	holdQuota("127.0.0.3")
	globalOverflow, _ := connect("127.0.0.4")
	_, err = call(ctx, globalOverflow, "/over-process-limit")
	require.Error(t, err)
	require.Zero(t, overLimit.Load())
	close(quotaRelease)
	served := []string{}
	for range 2 {
		select {
		case result := <-quotaDone:
			require.NoError(t, result.err)
			served = append(served, result.value)
		case <-ctx.Done():
			t.Fatal("admitted request did not finish")
		}
	}
	require.ElementsMatch(t, []string{"a", "b"}, served)
	require.Equal(t, 200, doAction(t, s, removeBody(t, "d", "d", "att")).Code)
	require.Equal(t, 204, doVault(t, s, http.MethodDelete, "a", "", "").Code)
	var last uint32
	select {
	case notice := <-wireA.goaway:
		require.Equal(t, http2.ErrCodeNo, notice.ErrCode)
		last = notice.LastStreamID
		require.Equal(t, uint32(3), last)
	case <-ctx.Done():
		t.Fatal("GOAWAY missing")
	}
	value, err = call(ctx, b, "/sibling")
	require.NoError(t, err)
	require.Equal(t, "b", value)
	assertResponseStream(wireB, 3)
	release <- struct{}{}
	select {
	case old := <-ended:
		require.Equal(t, "a", old)
	case <-ctx.Done():
		t.Fatal("old stream did not finish")
	}
	assertResponseStream(wireA, last)
	t.Logf("A received NO_ERROR GOAWAY(last_stream_id=%d); the held A response and the independent B response both used stream 3", last)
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

	require.Equal(t, 201, doVault(t, s, http.MethodPost, "a", strings.Replace(vaultCredential(), "sekret", "value-a", 1), "").Code)
	healthy, _ := connect("127.0.0.2")
	value, err = call(ctx, healthy, "/before-replacement")
	require.NoError(t, err)
	require.Equal(t, "a", value)
	require.NoError(t, child.Cmd.Process.Signal(syscall.SIGUSR1))
	require.Eventually(t, func() bool {
		_, statErr := os.Stat(strings.TrimSuffix(probe, ".py") + ".observed")
		return statErr == nil
	}, 2*time.Second, 5*time.Millisecond)
	_, err = call(ctx, c, "/fenced")
	require.Error(t, err)
	value, err = call(ctx, healthy, "/unaffected")
	require.NoError(t, err)
	require.Equal(t, "a", value)
	select {
	case exitErr := <-exited:
		var processErr *exec.ExitError
		require.ErrorAs(t, exitErr, &processErr)
		require.Equal(t, 87, processErr.ExitCode())
	case <-ctx.Done():
		t.Fatal("uncertain cleanup did not replace the child")
	}
	require.NoError(t, o.close(child))
	requireReadinessBlocked(t, s, "a", "a", "att")
	requireReadinessBlocked(t, s, "c", "c", "att")
	start := time.Now()
	next, err := o.launch(ctx, cfg, mitmproxy.Launch)
	require.NoError(t, err)
	t.Cleanup(func() { o.stop(next); require.NoError(t, o.close(next)) })
	o.published(next)
	require.NotEqual(t, handoff.ControlGeneration, o.sessions[next].handoff.ControlGeneration)
	waitReadiness(t, s, "a", "a", "att")
	waitReadiness(t, s, "c", "c", "att")
	t.Logf("fresh child launch and replay of two subjects: %s", time.Since(start))
	for uid, src := range map[string]string{"a": "127.0.0.2", "c": "127.0.0.3"} {
		fresh, _ := connect(src)
		value, err = call(ctx, fresh, "/after-replay")
		require.NoError(t, err)
		require.Equal(t, uid, value)
	}
}
