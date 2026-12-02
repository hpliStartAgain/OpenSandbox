#!/usr/bin/env python3
# Copyright 2026 The OpenSandbox Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Verify explicit HTTP/80 against the standalone egress daemon from an ARM KVM guest.

Run inside a fresh disposable linux/arm64 egress test container with --network none,
NET_ADMIN, /dev/kvm and /dev/net/tun. Supply nft, ip, mke2fs, openssl, Python,
the production mitmproxy account/config/addon and pinned mitmdump 11.0.2.
Prebuild the daemon and guest from the same checkout (from components/egress):

    go build -o /assets/egress .
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /assets/guest tests/fixtures/firecracker_http_guest.go
    python3 tests/firecracker_arm_http.py /assets/egress /assets/guest /assets/firecracker /assets/vmlinux

The pinned VMM is the upstream v1.12.1 aarch64 release binary. The kernel is
firecracker-ci/v1.12/aarch64/vmlinux-6.1.128 from the upstream spec.ccfc.min bucket.
The test checks their hashes and makes no network downloads.
"""

import argparse
import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

ORIGIN = "192.0.2.19"
SOURCE = "198.18.0.2"
GATEWAY = "198.18.0.1"
HOST = "api.example.com"
API = "http://127.0.0.1:18080"
TAP = "tap-osep-http"
TESTS = Path(__file__).resolve().parent
LOCAL_HTTP = build_opener(ProxyHandler({}))


def check_binary(path, digest):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"unexpected SHA-256 for {path.name}")


def run(*args):
    subprocess.run(args, check=True)


def request(method, path, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = Request(
        API + path,
        data=body,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with LOCAL_HTTP.open(req, timeout=3) as resp:
        return resp.status


def wait_ready(check, child, description, retry_codes):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError(f"egress exited before {description}")
        try:
            if check() == 200:
                return
        except HTTPError as exc:
            if exc.code not in retry_codes:
                raise
        except URLError:
            pass
        time.sleep(0.1)
    raise TimeoutError(description)


def start(stack, command, **kwargs):
    proc = subprocess.Popen(command, **kwargs)

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    stack.callback(stop)
    return proc


def action(operation, detail, event):
    envelope = {
        "apiVersion": "sandbox.fast.io/actions/v1",
        "operation": operation,
        "invocationId": event,
        "sandbox": {"uid": "arm-http"},
        "revision": {
            "specGeneration": 1,
            "runtimeInstanceId": "arm-guest",
            "attachmentId": "arm-tap",
            "routeGeneration": 1,
        },
        **detail,
    }
    return request("POST", "/_fastlet/v1/actions", envelope)


def vault(value, revision=None):
    body = {
        "credentials": [
            {"name": "fixture", "source": {"type": "inline", "value": value}}
        ],
        "bindings": [
            {
                "name": "api",
                "match": {"hosts": [HOST], "schemes": ["http"]},
                "auth": {"type": "bearer", "credential": "fixture"},
            }
        ],
    }
    if revision is not None:
        with LOCAL_HTTP.open(API + "/vault/arm-http", timeout=3) as response:
            current = json.load(response)
        if current.get("revision") != revision:
            raise RuntimeError("unexpected Vault revision before rotation")
        body["expectedRevision"] = revision
        if current.get("patchRequiresExpectedRevision") is True:
            body["callerSuppliedExpectedRevision"] = True
    status = request("PUT" if revision is not None else "POST", "/vault/arm-http", body)
    if status != (200 if revision is not None else 201):
        raise RuntimeError(f"unexpected vault status {status}")


def verify(args, work, stack):
    run("ip", "tuntap", "add", "dev", TAP, "mode", "tap")
    stack.callback(run, "ip", "link", "del", TAP)
    run("ip", "addr", "add", GATEWAY + "/30", "dev", TAP)
    run("ip", "link", "set", TAP, "up")
    run("ip", "addr", "add", ORIGIN + "/32", "dev", "lo")
    stack.callback(run, "ip", "addr", "del", ORIGIN + "/32", "dev", "lo")

    first, second = secrets.token_hex(16), secrets.token_hex(16)
    first_seen = threading.Event()
    second_seen = threading.Event()

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.headers.get("Host") != HOST or self.path not in (
                "/first",
                "/second",
            ):
                self.send_error(404)
                return
            header = self.headers.get("Authorization")
            result = {
                f"Bearer {first}": "first",
                f"Bearer {second}": "second",
                None: "absent",
            }.get(header)
            if result is None:
                self.send_error(403)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result.encode())
            if self.path == "/first" and result == "first":
                first_seen.set()
            if self.path == "/second" and result == "second":
                second_seen.set()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((ORIGIN, 80), Origin)
    stack.callback(server.server_close)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    start(
        stack,
        [sys.executable, TESTS / "fast_sandbox_upstream.py", "dns"],
        env={**os.environ, "EXT_ANSWER": f"{HOST}={ORIGIN}"},
    )

    root = work / "root"
    for d in ("dev", "proc", "sys"):
        (root / d).mkdir(parents=True)
    shutil.copy(args.guest, root / "init")
    disk = work / "root.ext4"
    with disk.open("wb") as out:
        out.truncate(48 * 1024 * 1024)
    run("mke2fs", "-q", "-t", "ext4", "-F", "-d", root, disk)
    cfg = {
        "boot-source": {
            "kernel_image_path": str(args.kernel),
            "boot_args": (
                f"console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/init ip={SOURCE}::{GATEWAY}:255.255.255.252:guest:eth0:off"
            ),
        },
        "drives": [
            {
                "drive_id": "root",
                "path_on_host": str(disk),
                "is_root_device": True,
                "is_read_only": True,
            }
        ],
        "network-interfaces": [
            {"iface_id": "eth0", "guest_mac": "06:00:ac:10:00:02", "host_dev_name": TAP}
        ],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 192},
    }
    config = work / "firecracker.json"
    config.write_text(json.dumps(cfg))

    seed = work / "seed"
    seed.mkdir(mode=0o700)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=ARM HTTP fixture",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            seed / "tls.key",
            "-out",
            seed / "tls.crt",
        ],
        stderr=subprocess.DEVNULL,
        check=True,
    )
    env = {
        **os.environ,
        "OPENSANDBOX_EGRESS_PROFILE": "fast-sandbox",
        "OPENSANDBOX_EGRESS_MODE": "dns+nft",
        "OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT": "true",
        "OPENSANDBOX_EGRESS_MITM_CA_SEED_DIR": str(seed),
        "OPENSANDBOX_EGRESS_HTTP_ADDR": "127.0.0.1:18080",
        "OPENSANDBOX_EGRESS_DNS_UPSTREAM": "127.0.0.1:5300",
        "OPENSANDBOX_EGRESS_DNS_UPSTREAM_PROBE": HOST,
        "OPENSANDBOX_EGRESS_POLICY_DIR": str(work / "state/policy"),
        "OPENSANDBOX_EGRESS_VAULT_DIR": str(work / "state/vault"),
    }
    (work / "state").mkdir()
    child = start(stack, [args.egress], env=env)
    wait_ready(lambda: request("GET", "/healthz"), child, "egress healthz", {503})
    binding = {
        "attachment": {
            "network": {
                "ip": SOURCE,
                "gateway": GATEWAY,
                "privateCidr": "198.18.0.0/30",
                "hostVeth": TAP,
            }
        },
        "binding": {
            "input": json.dumps(
                {
                    "defaultAction": "deny",
                    "egress": [{"action": "allow", "target": HOST}],
                }
            )
        },
    }
    action("SET_BINDING", binding, "bind")
    for hook in ("sandbox.runtime-ready", "sandbox.data-plane-ready"):
        wait_ready(
            lambda hook=hook: action(
                "LIFECYCLE_HOOK", {"hook": {"name": hook, "sequence": 1}}, hook
            ),
            child,
            hook,
            {409, 503},
        )
    vault(first)
    # Read the daemon-owned DNAT map before booting the guest.
    installed = subprocess.check_output(
        ["nft", "-n", "list", "map", "inet", "opensandbox_gateway_mitm", "dnat_v4"],
        text=True,
    )
    mapping = f"{SOURCE} : {GATEWAY} . 18081"
    if mapping not in installed:
        raise RuntimeError("egress did not install the guest MITM destination")
    print(f"daemon DNAT map: {mapping}", flush=True)
    serial = work / "serial.log"
    with serial.open("wb") as output:
        vm = start(
            stack,
            [args.firecracker, "--no-api", "--config-file", config],
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            if not first_seen.wait(25):
                raise TimeoutError("origin never observed the initial credential")
            vault(second, revision=1)
            if vm.wait(timeout=30) != 0:
                raise RuntimeError("Firecracker failed")
        finally:
            output.flush()
            lines = serial.read_text(errors="replace").splitlines()
            for line in lines:
                if "GUEST_HTTP" in line or "Firecracker exiting" in line:
                    print(line, flush=True)
    if "GUEST_HTTP_PASS" not in lines or not second_seen.is_set():
        raise RuntimeError("guest and origin did not both confirm rotation")
    print(
        "PASS ARM guest DNS and HTTP/80 through standalone egress, including vault rotation"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("egress", "guest", "firecracker", "kernel"):
        parser.add_argument(name, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    interfaces = json.loads(subprocess.check_output(["ip", "-j", "link"]))
    if (
        platform.machine() != "aarch64"
        or not Path("/.dockerenv").exists()
        or [link["ifname"] for link in interfaces] != ["lo"]
        or os.getuid() != 0
    ):
        parser.error(
            "requires a fresh root linux/arm64 Docker container with --network none"
        )
    check_binary(
        args.firecracker,
        "88b9cf714a8cf5d7ab6d45112123cd94cf7641e329f779bc674692cc10407655",
    )
    check_binary(
        args.kernel, "cb1291c66bca75bc11cb9c8357fcef9965bb1786dffcb42a60923c3e0e49f319"
    )
    with tempfile.TemporaryDirectory(prefix="arm-http-") as tmp, ExitStack() as stack:
        verify(args, Path(tmp), stack)


if __name__ == "__main__":
    main()
