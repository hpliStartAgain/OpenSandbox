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

//go:build linux

package fastsandboxnft

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/opensandbox/egress/pkg/nftables"
	"github.com/alibaba/opensandbox/egress/pkg/policy"
	"github.com/alibaba/opensandbox/egress/pkg/subject"
	"github.com/stretchr/testify/require"
)

// Run only in a private network and mount namespace. Two source addresses
// share a client namespace, a routed peer hosts the external endpoint, and
// DNAT redirects a second port to a listener in the router namespace.
func TestSubjectCutoverKernelFlows(t *testing.T) {
	switch os.Getenv("OPENSANDBOX_NFT_TEST") {
	case "1":
		cmd := exec.Command("unshare", "--mount", "--net", os.Args[0], "-test.run=^TestSubjectCutoverKernelFlows$", "-test.v")
		cmd.Env = append(os.Environ(), "OPENSANDBOX_NFT_TEST=cutover-netns")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		t.Logf("%s", out)
		return
	case "cutover-netns":
	default:
		t.Skip("requires nft, iproute2 and private network/mount namespaces")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	setup := `
mount -t tmpfs none /run
mount -t proc proc /proc
if ! test -e /proc/sys/net/bridge/bridge-nf-call-iptables; then
	echo 'this fixture requires the br_netfilter kernel module' >&2
	exit 1
fi
sysctl -qw net.bridge.bridge-nf-call-iptables=1
ip netns add client
ip netns add peer
ip link add lan type veth peer name eth0 netns client
ip link add wan type veth peer name eth0 netns peer
ip link add br0 type bridge
ip link add lanpeer type veth peer name eth1 netns peer
ip link set lan master br0
ip link set lanpeer master br0
ip link set lanpeer up
ip link set br0 type bridge nf_call_iptables 1
ip -details link show br0 | grep -q 'nf_call_iptables 1'
ip link set br0 up
ip addr add 10.88.0.1/24 dev br0
ip netns exec peer ip link set eth1 up
ip netns exec peer ip addr add 10.88.0.4/24 dev eth1
ip addr add 10.89.0.1/24 dev wan
ip link set lan up
ip link set wan up
ip netns exec client ip link set eth0 up
ip netns exec client ip addr add 10.88.0.2/24 dev eth0
ip netns exec client ip addr add 10.88.0.3/24 dev eth0
ip netns exec client ip route add default via 10.88.0.1
ip netns exec peer ip link set eth0 up
ip netns exec peer ip addr add 10.89.0.2/24 dev eth0
ip netns exec peer ip route add default via 10.89.0.1
sysctl -qw net.ipv4.ip_forward=1
nft -f - <<'EOF'
add table inet test_redirect
add chain inet test_redirect gateway { type nat hook prerouting priority dstnat; }
add rule inet test_redirect gateway ip saddr 10.88.0.0/24 tcp dport 80 redirect to :18081
EOF
`
	out, err := exec.CommandContext(ctx, "sh", "-eu", "-c", setup).CombinedOutput()
	require.NoError(t, err, "%s", out)
	a := NewApplier(nil, Options{SubjectCutover: true, MitmRedirectPort: 18081})
	s := subject.FromSandboxUID("subject")
	other := subject.FromSandboxUID("other")
	pol, err := policy.ParsePolicy(`{"defaultAction":"deny","egress":[{"action":"allow","target":"example.com"},{"action":"allow","target":"10.88.0.4"}]}`)
	require.NoError(t, err)
	lease := []nftables.ResolvedIP{{Addr: netip.MustParseAddr("10.89.0.2"), TTL: time.Hour}}
	for st, ip := range map[subject.Subject]string{s: "10.88.0.2", other: "10.88.0.3"} {
		att := testSlot("test", ip)
		att.Gateway = netip.MustParseAddr("10.88.0.1")
		require.NoError(t, a.ApplyDenyFirst(ctx, st, att))
		require.NoError(t, a.ApplyPolicy(ctx, st, pol))
		require.NoError(t, a.AddResolvedIPs(ctx, st, "example.com", lease))
	}
	start := func(ns, role, local, dest string) (io.WriteCloser, *bufio.Scanner) {
		args := []string{os.Args[0], "-test.run=^TestSubjectCutoverSocket$"}
		if ns != "" {
			args = append([]string{"ip", "netns", "exec", ns}, args...)
		}
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "CUTOVER_SOCKET_ROLE="+role, "CUTOVER_SOCKET_LOCAL="+local, "CUTOVER_SOCKET_DEST="+dest)
		cmd.Stderr = os.Stderr
		in, err := cmd.StdinPipe()
		require.NoError(t, err)
		out, err := cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())
		t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
		return in, bufio.NewScanner(out)
	}
	read := func(sc *bufio.Scanner) string {
		require.True(t, sc.Scan(), "socket worker exited: %v", sc.Err())
		return sc.Text()
	}
	_, listenRemote := start("peer", "listen", "10.89.0.2:18080", "")
	require.Equal(t, "ready", read(listenRemote))
	_, listenLocal := start("", "listen", "0.0.0.0:18081", "")
	require.Equal(t, "ready", read(listenLocal))
	connectTo := func(source, dst, want string) func(string) {
		in, sc := start("client", "dial", source, dst)
		require.Equal(t, want, read(sc))
		return func(expect string) {
			_, err := fmt.Fprintln(in, "send")
			require.NoError(t, err)
			require.Equal(t, expect, read(sc))
		}
	}
	connect := func(source, port, want string) func(string) { return connectTo(source, "10.89.0.2:"+port, want) }
	_, bridgeListener := start("peer", "listen", "10.88.0.4:18080", "")
	require.Equal(t, "ready", read(bridgeListener))
	bridged := connectTo("10.88.0.2", "10.88.0.4:18080", "ready")
	bridged("echo")
	direct := connect("10.88.0.2", "18080", "ready")
	redirect := connect("10.88.0.2", "80", "ready")
	otherDirect := connect("10.88.0.3", "18080", "ready")
	direct("echo")
	redirect("echo")
	otherDirect("echo")
	// Re-check an already established bridged connection in both directions
	// against a static allow under br_netfilter. No socket is reopened.
	retain, err := a.BeginPolicyCutover(ctx, s)
	require.NoError(t, err)
	require.NoError(t, a.ApplyPolicyAtCutover(ctx, s, pol, retain))
	require.NoError(t, a.EndPolicyCutover(ctx, retain))
	bridged("echo")
	require.NoError(t, a.AddResolvedIPs(ctx, s, "example.com", lease))
	direct("echo")
	gate, err := a.BeginPolicyCutover(ctx, s)
	require.NoError(t, err)
	bridged("blocked")
	direct("blocked")
	redirect("blocked")
	otherDirect("echo")
	connect("10.88.0.2", "18080", "blocked")
	connect("10.88.0.2", "80", "blocked")
	connect("10.88.0.3", "80", "ready")("echo")
	// Rebuild the shared table while the cutover is live. B's replacement
	// explicitly permits the destination after the reload clears all leases.
	allow, err := policy.ParsePolicy(`{"defaultAction":"allow"}`)
	require.NoError(t, err)
	require.NoError(t, a.ApplyAlwaysRulesReload(ctx, nil, map[subject.Subject]*policy.NetworkPolicy{s: pol, other: allow}))
	direct("blocked")
	otherDirect("echo")
	gateRetry, err := a.BeginPolicyCutover(ctx, s)
	require.NoError(t, err)
	require.Same(t, gate, gateRetry)
	require.NoError(t, a.ApplyPolicyAtCutover(ctx, s, policy.DefaultDenyPolicy(), gate))
	require.NoError(t, a.EndPolicyCutover(ctx, gate))
	bridged("blocked")
	direct("blocked")
	redirect("blocked")
	otherDirect("echo")
	connect("10.88.0.2", "18080", "blocked")
	connect("10.88.0.2", "80", "blocked")
	// A successor policy permits fresh direct and redirected connections.
	require.NoError(t, a.ApplyPolicy(ctx, s, pol))
	require.NoError(t, a.AddResolvedIPs(ctx, s, "example.com", lease))
	direct = connect("10.88.0.2", "18080", "ready")
	redirect = connect("10.88.0.2", "80", "ready")
	direct("echo")
	redirect("echo")

	// The operator cut closes both subjects before replacing their shared
	// table. The port cap reviews both directions of pre-existing TCP
	// connections, including packets redirected to the local proxy.
	gates := make(map[subject.Subject]*PolicyCutover)
	for _, member := range []subject.Subject{s, other} {
		gates[member], err = a.BeginPolicyCutover(ctx, member)
		require.NoError(t, err)
	}
	direct("blocked")
	otherDirect("blocked")
	floor := []policy.PortRange{{Lo: 80, Hi: 80}, {Lo: 18080, Hi: 18080}}
	limited := policy.MergeAlwaysOverlay(allow, []policy.EgressRule{policy.NewPortFloorDenyRule(floor)}, nil)
	require.NoError(t, a.ApplyAlwaysRulesReload(ctx, floor, map[subject.Subject]*policy.NetworkPolicy{s: limited, other: limited}))
	redirect("blocked")
	require.NoError(t, a.ReleaseOverlayCutovers(ctx, gates))
	direct("blocked")
	redirect("blocked")
	otherDirect("blocked")
	connect("10.88.0.3", "80", "blocked")
	_, allowedListener := start("peer", "listen", "10.89.0.2:18082", "")
	require.Equal(t, "ready", read(allowedListener))
	connect("10.88.0.2", "18082", "ready")("echo")
	connect("10.88.0.3", "18082", "ready")("echo")
}

func TestSubjectCutoverSocket(t *testing.T) {
	local := os.Getenv("CUTOVER_SOCKET_LOCAL")
	switch os.Getenv("CUTOVER_SOCKET_ROLE") {
	case "listen":
		ln, err := net.Listen("tcp4", local)
		require.NoError(t, err)
		defer ln.Close()
		fmt.Println("ready")
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	case "dial":
		d := net.Dialer{Timeout: 350 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
		conn, err := d.Dial("tcp4", os.Getenv("CUTOVER_SOCKET_DEST"))
		if err != nil {
			fmt.Println("blocked")
			return
		}
		defer conn.Close()
		fmt.Println("ready")
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			require.Equal(t, "send", strings.TrimSpace(sc.Text()))
			require.NoError(t, conn.SetDeadline(time.Now().Add(350*time.Millisecond)))
			_, err := conn.Write([]byte{'x'})
			if err == nil {
				var b [1]byte
				_, err = io.ReadFull(conn, b[:])
			}
			if err == nil {
				fmt.Println("echo")
			} else {
				fmt.Println("blocked")
			}
		}
	default:
		t.Skip("used by TestSubjectCutoverKernelFlows")
	}
}
