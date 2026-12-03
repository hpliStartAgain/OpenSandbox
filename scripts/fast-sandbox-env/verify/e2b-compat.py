# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Opt-in real-backend observations. No SDK patches, bypasses or cluster writes."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
from threading import Event, Thread
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

SDK_VERSION = "2.62.1"
LIMIT = 1 << 20
# Each leaf is a required Gate 1a observation, not a promise of implemented coverage.
# Later-gate clauses in OSEP T1/T2/T5 are explicitly outside this denominator.
PLAN = {
    "T1": ("path-families", "trailing-prefix", "unsupported", "unsupported-options", "unsupported-schema-inventory",
           "idempotency", "no-root-routes", "no-root-mutation-routes"),
    "T2": ("raw-default", "sdk-default", "raw-sixty", "sdk-sixty", "raw-null", "raw-bool", "raw-float", "raw-fractional",
           "raw-string", "raw-negative", "raw-zero", "raw-one", "raw-59", "raw-above-limit",
           "sdk-zero", "sdk-one", "sdk-59", "sdk-above-limit", "sdk-null-type-errors", "credential-missing", "credential-wrong",
           "sdk-delete", "repeat-delete", "sdk-delete-release"),
    "T3": ("tls-sdk", "stdout-stderr", "nonzero", "command-timeout", "disconnect", "text", "binary",
           "overwrite", "missing-path", "private-directory", "permissions", "file-limits", "provenance", "envd-only-restore",
           "aggregate-readiness", "authenticated-envd", "selected-headers", "selected-hostname"),
    "T4": ("two-instances", "public-token-denials", "hmac-restart", "metadata-tampering", "selectors-ports",
           "management-endpoints", "direct-backend-bypass", "peer-bypass", "guest-localhost-bypass",
           "cold-start-race", "clone-race", "restart-race", "golden-credential-audit", "log-credential-audit"),
    "T5": ("adapter-restart", "backend-failure", "backend-restart", "native-delete", "native-delete-release",
           "sdk-delete-stream-control", "native-delete-stream-control", "expiry-stream-control",
           "sdk-delete-stream-close", "sdk-delete-synchronous-close", "native-delete-stream-close",
           "sdk-delete-route", "native-delete-route", "expiry", "expiry-stream-close", "expiry-route",
           "expiry-record-cleanup", "lost-response-single-create", "lost-response-product-cleanup",
           "lost-response-record-cleanup", "native-create-response-loss", "native-delete-response-loss",
           "observer-failure", "stale-admission", "stale-cache", "unknown-state-rejection"),
}
CORE = ("preflight", "static-audit-inputs", "external-receipts", "first-sdk-loop", "operator-cleanup")
CASES = CORE + tuple(case for group in PLAN.values() for case in group)
EXCLUDED = {"metadata-tampering", "selectors-ports", "management-endpoints", "direct-backend-bypass",
            "peer-bypass", "guest-localhost-bypass", "cold-start-race", "clone-race", "restart-race",
            "golden-credential-audit", "log-credential-audit"}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class RunInterrupted(TimeoutError):
    pass


def digest(path):
    with Path(path).open("rb") as stream:
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(65536), b""):
            result.update(block)
        return result.hexdigest()


def load_json(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "JSON input size")
    return json.loads(raw)


def loopback_url(raw):
    parsed = urlsplit(raw)
    require(parsed.scheme in {"http", "https"} and parsed.hostname == "127.0.0.1", "loopback URL required")
    require(not (parsed.username or parsed.password or parsed.query or parsed.fragment), "plain loopback URL required")
    require(parsed.path.rstrip("/") == "/v1" and parsed.port, "native /v1 URL required")
    return raw.rstrip("/")


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value), "resource ID")
    return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(method, url, headers=None, data=None, timeout=10):
    """One HTTP/1.1 attempt, no environment proxy, redirects or mutation replay."""
    opener = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(url, data=data, headers=headers or {}, method=method)
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    with response:
        body = response.read(LIMIT + 1)
        require(len(body) <= LIMIT, "HTTP body limit")
        return response.status, body


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


class Results:
    def __init__(self, output):
        self.output = output
        self.data = {"schema": "osep0027-e10a-v2", "run": "e10-" + secrets.token_hex(12),
                     "started_at": datetime.now(timezone.utc).isoformat(),
                     "sdk": SDK_VERSION, "http_version": "1.1", "request_retries": 0,
                     "connection_retries": 0,
                     "denominator": PLAN, "claim": "observations_require_independent_review",
                     "cases": {case: {"result": "NOT_RUN", "reason": "not_implemented_or_prerequisite_missing"} for case in CASES}}
        for case in EXCLUDED:
            self.data["cases"][case]["reason"] = "outside_authorized_dynamic_test_scope_requires_separate_evidence"

    @contextmanager
    def case(self, name):
        require(name in CASES and name not in EXCLUDED, "unknown or prohibited case")
        started = time.monotonic()
        details = {}
        try:
            yield details
        except Exception as exc:
            # SDK, urllib and subprocess exceptions can embed credentials/URLs.
            outcome = {"result": "FAIL", "error_type": type(exc).__name__,
                       "elapsed_s": round(time.monotonic() - started, 3), **details}
            self.data.setdefault("first_failure", {"case": name, "error_type": type(exc).__name__})
            if isinstance(exc, RunInterrupted):
                raise
        else:
            outcome = {"result": "PASS", "elapsed_s": round(time.monotonic() - started, 3), **details}
        finally:
            previous = self.data["cases"][name]
            if previous["result"] == "FAIL":
                previous.setdefault("later_attempts", []).append(outcome)
            else:
                self.data["cases"][name] = outcome
            self.save()

    def save(self):
        statuses = [case["result"] for case in self.data["cases"].values()]
        result = "FAIL" if "FAIL" in statuses else "NOT_RUN" if "NOT_RUN" in statuses else "PASS"
        self.data["result"] = result
        for group, names in PLAN.items():
            self.data.setdefault("coverage", {})[group] = {
                status: sum(self.data["cases"][name]["result"] == status for name in names)
                for status in ("PASS", "FAIL", "NOT_RUN")}
        temp = self.output / "results.tmp"
        temp.write_text(json.dumps(self.data, indent=2) + "\n")
        temp.replace(self.output / "results.json")


class Native:
    def __init__(self, spec, run):
        self.spec, self.run = spec, run
        self.headers = {"OPEN-SANDBOX-API-KEY": os.environ["E10_NATIVE_API_KEY"]}
        self.adapter_id = run
        self.owned = set()

    def call(self, method, path):
        code, raw = http(method, self.spec["native_url"] + path, self.headers)
        return code, json.loads(raw) if raw else None

    def metadata(self, case):
        return {"osep0027-run": self.run, "osep0027-case": case}

    def own(self, item, case=None):
        identifier(item["id"])
        metadata = item["metadata"]
        require(metadata.get("osep0027-run") == self.run and metadata.get("e2b-shim-adapter") == self.adapter_id,
                "native ownership mismatch")
        require(case is None or metadata.get("osep0027-case") == case, "native case mismatch")
        return item["id"]

    def discover(self, case):
        items, seen = [], set()
        for page in range(1, 6):
            query = urlencode({"metadata": urlencode(self.metadata(case)), "page": page, "pageSize": 20})
            code, body = self.call("GET", "/sandboxes?" + query)
            require(code == 200 and isinstance(body, dict), "native list unavailable")
            records, pagination = body["items"], body["pagination"]
            require(isinstance(records, list) and len(records) <= 20, "list bound")
            require(type(pagination["page"]) is int and pagination["page"] == page and
                    pagination["pageSize"] == 20 and type(pagination["hasNextPage"]) is bool, "pagination shape")
            require(type(pagination["totalPages"]) is int and 0 <= pagination["totalPages"] <= 5 and
                    type(pagination["totalItems"]) is int and 0 <= pagination["totalItems"] <= 100, "pagination bound")
            for item in records:
                ident = self.own(item, case)
                require(ident not in seen, "duplicate native ID")
                seen.add(ident)
                items.append(item)
                self.owned.add(ident)
            if not pagination["hasNextPage"]:
                require(len(items) == pagination["totalItems"] and
                        pagination["totalPages"] == (page if items else 0), "partial native list")
                return items
            require(len(records) == 20 and pagination["totalPages"] > page, "inconsistent pagination")
        raise AssertionError("native list page limit")

    def cr_uid(self, ident):
        identifier(ident)
        result = subprocess.run(["kubectl", "--context", self.spec["context"], "-n", self.spec["namespace"],
                                 "get", "sandboxes.sandbox.fast.io", ident, "--ignore-not-found",
                                 "--request-timeout=5s", "-o", "jsonpath={.metadata.uid}"],
                                capture_output=True, text=True, timeout=8, check=True)
        uid = result.stdout.strip()
        require(not uid or re.fullmatch(r"[a-f0-9-]{36}", uid), "CR UID format")
        return uid

    def cr_observation(self, ident):
        result = subprocess.run(["kubectl", "--context", self.spec["context"], "-n", self.spec["namespace"],
                                 "get", "sandboxes.sandbox.fast.io", identifier(ident), "--ignore-not-found",
                                 "--request-timeout=5s", "-o", "json"], capture_output=True, timeout=8, check=True)
        require(len(result.stdout) <= LIMIT, "CR observation size")
        return json.loads(result.stdout) if result.stdout.strip() else None

    def runtime_paths_absent(self, node, uid, absent=True):
        require(re.fullmatch(r"[0-9a-f-]{36}", uid), "runtime UID required")
        require(node in self.spec["runtime_nodes"], "unconfigured runtime node")
        for suffix in ("sandboxes/" + uid, "jails/firecracker/" + uid[:32]):
            path = "/var/lib/fast-sandbox/firecracker/" + suffix
            predicate = ["test", "!", "-e", path] if absent else ["test", "-d", path]
            result = subprocess.run(["docker", "exec", node, *predicate], capture_output=True, timeout=5)
            require(result.returncode in {0, 1}, "runtime path observation failed")
            if result.returncode:
                return False
        return True

    def locate_runtime(self, uid):
        nodes = [node for node in self.spec["runtime_nodes"] if self.runtime_paths_absent(node, uid, absent=False)]
        require(len(nodes) == 1, "exactly one node must contain both running UID paths")
        return nodes[0]

    def vmm_absent(self, node, uid):
        require(node in self.spec["runtime_nodes"] and re.fullmatch(r"[0-9a-f-]{36}", uid), "VMM identity")
        # Fixed read-only observer. Arguments are validated and never interpolated into shell code.
        script = '''for p in /proc/[0-9]*/cmdline; do
          [ -r "$p" ] || continue
          read -r comm < "${p%/cmdline}/comm" || continue
          case "$comm" in firecracker*)
            c=$(tr '\\000' ' ' < "$p") || exit 2
            case "$c" in *"$1"*|*"$2"*) exit 1;; esac;; esac
        done'''
        result = subprocess.run(["docker", "exec", node, "sh", "-c", script, "e10-observer", uid, uid[:32]],
                                capture_output=True, timeout=8)
        require(result.returncode in {0, 1}, "VMM observation failed")
        return result.returncode == 0

    def wait_expired(self, ident, uid, node, case="expiry"):
        started = time.monotonic()
        while True:
            code, item = self.call("GET", "/sandboxes/" + identifier(ident))
            cr = self.cr_observation(ident)
            require(code in {200, 404}, "expiry observation failed")
            if cr:
                require(cr["metadata"]["uid"] == uid, "expiry CR identity changed")
            terminal = code == 404 and cr is None
            if code == 200:
                require(item["id"] == ident, "expiry native identity changed")
                self.own(item, case)
                terminal = (item["status"]["state"] == "Terminated" and cr is not None and
                            cr["status"]["runtime"]["state"] == "Stopped")
            if terminal and self.runtime_paths_absent(node, uid) and self.vmm_absent(node, uid):
                return {"convergence_s": round(time.monotonic() - started, 3), "native_http": code,
                        "native_state": "Terminated" if code == 200 else "Absent", "cr_retained": cr is not None,
                        "cr_uid": uid, "runtime_uid_paths_absent": True, "vmm_absent": True}
            require(time.monotonic() - started < 90, "expiry terminal deadline")
            time.sleep(.5)

    def running(self, ident, case):
        code, item = self.call("GET", "/sandboxes/" + identifier(ident))
        require(code == 200 and item["id"] == ident, "native allocation missing")
        self.own(item, case)
        self.owned.add(ident)
        require(item["status"]["state"] == "Running", "native allocation not Running")
        uid = self.cr_uid(ident)
        require(uid, "native CR missing")
        return uid

    def absent(self, ident):
        code, _ = self.call("GET", "/sandboxes/" + identifier(ident))
        require(code in {200, 404}, "native observation failed")
        return code == 404 and not self.cr_uid(ident)

    def existence(self, ident, uid):
        code, item = self.call("GET", "/sandboxes/" + identifier(ident))
        cr = self.cr_observation(ident)
        if cr:
            require(cr["metadata"]["uid"] == uid, "native CR identity changed")
        state = "UNKNOWN"
        if code == 404 and cr is None:
            state = "ABSENT"
        elif code == 200:
            require(item["id"] == ident, "native identity changed")
            self.own(item)
            if item["status"]["state"] == "Terminated" and cr and cr["status"]["runtime"]["state"] == "Stopped":
                state = "TERMINATED"
            elif item["status"]["state"] == "Running" and cr:
                state = "PRESENT"
        return {"native_http": code, "native_state": state}

    def wait_absent(self, ident, seconds):
        started = time.monotonic()
        while True:
            if self.absent(ident):
                return round(time.monotonic() - started, 3)
            require(time.monotonic() - started < seconds, "native reclamation deadline")
            time.sleep(.5)

    def delete(self, ident):
        code, item = self.call("GET", "/sandboxes/" + identifier(ident))
        if code == 404:
            return
        require(code == 200 and item["id"] == ident, "native ownership read failed")
        self.own(item)
        code, _ = self.call("DELETE", "/sandboxes/" + ident)
        require(code in {204, 404}, "native delete failed")


def process_identity(spec):
    """An operator assertion of an existing dedicated identity, never a UID allocator."""
    identity = spec.get("process_identity", {})
    require(set(identity) == {"uid", "gid", "trust"} and identity["trust"] == "dedicated", "dedicated identity required")
    uid, gid = identity["uid"], identity["gid"]
    minimum = 501 if platform.system() == "Darwin" else 1000
    require(type(uid) is int and minimum <= uid < 2**31 and uid != 65534 and
            type(gid) is int and 0 < gid < 2**31, "ordinary non-root identity required")
    require(pwd.getpwuid(uid).pw_gid == gid, "identity primary group mismatch")
    require(os.geteuid() in {0, uid} and (os.geteuid() == 0 or os.getegid() == gid), "cannot assume process identity")
    if os.geteuid() != 0:
        require(set(os.getgroups()) <= {gid}, "unprivileged launcher has supplementary groups")
    return uid, gid


def private_directory(path, uid):
    """Match the shim's ancestor rules; do not chmod, resolve or repair unsafe input."""
    require(path.is_absolute() and str(path) == os.path.normpath(str(path)), "canonical process directory")
    for current in (path, *path.parents):
        st = current.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in {0, uid}, "unsafe process directory owner/type")
        require(not st.st_mode & 0o022 or st.st_uid == 0 and st.st_mode & stat.S_ISVTX, "unsafe writable ancestor")
        if current == path:
            require(st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o700, "private directory must be owned 0700")


class Pair:
    def __init__(self, spec, run, temp):
        self.processes, self.urls = {}, {}
        self.spec, self.run = spec, run
        require(type(spec.get("admission_ipc", False)) is bool and
                spec.get("process_mode", "separate") in {"separate", "serve"} and
                not (spec.get("admission_ipc") and spec.get("process_mode") == "serve"), "IPC topology")
        self.uid, self.gid = process_identity(spec)
        require(temp.lstat().st_uid in {os.geteuid(), self.uid} and
                stat.S_IMODE(temp.lstat().st_mode) == 0o700 and not any(temp.iterdir()), "fresh private process directory")
        if os.geteuid() == 0:
            os.chown(temp, self.uid, self.gid)
        private_directory(temp, self.uid)
        self.admission_dir = temp / "ipc"
        if spec.get("admission_ipc"):
            require(len(os.fsencode(self.admission_dir / "admission.sock")) < 104, "short IPC socket path required")
        self.binary = temp / "shim"
        shutil.copyfile(spec["shim_binary"], self.binary)
        require(digest(self.binary) == spec["shim_sha256"], "staged shim digest mismatch")
        self.binary.chmod(0o500)
        self.env = {"PATH": os.environ["PATH"], "HOME": str(temp), "NO_PROXY": "*",
                    "E10_NATIVE_API_KEY": os.environ["E10_NATIVE_API_KEY"],
                    "E10_ADAPTER_KEY": secrets.token_urlsafe(32), "E10_HMAC_KEY": secrets.token_urlsafe(48)}
        config = {
            "compat_prefix": spec.get("compat_prefix", "/compat/e2b"), "native_api_url": spec["native_url"],
            "adapter_id": run, "domain": "osep0027.invalid", "hmac_key_version": "v1",
            "timeout_max_seconds": spec["timeout_max_seconds"],
            "templates": [{"template_id": "base", "native_template_id": spec["native_template_id"],
                           "revision": "e10", "default_user": spec["default_user"], "expected_envd_version": "0.8.0"}],
            "adapter_api_key": {"env": "E10_ADAPTER_KEY"}, "native_api_key": {"env": "E10_NATIVE_API_KEY"},
            "hmac_key": {"env": "E10_HMAC_KEY"},
        }
        self.path = temp / "shim.json"
        self.path.write_text(json.dumps(config))
        self.path.chmod(0o400)
        if os.geteuid() == 0:
            for path in (self.path, self.binary):
                os.chown(path, self.uid, self.gid)
        for role, port in spec.get("listen_ports", {}).items():
            self.urls[role] = "http://127.0.0.1:" + str(port)

    def start(self, role):
        require(role in {"adapter", "router"}, "shim role")
        require(process_identity(self.spec) == (self.uid, self.gid), "process identity changed")
        private_directory(self.path.parent, self.uid)
        if role not in self.urls:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                self.urls[role] = "http://127.0.0.1:" + str(sock.getsockname()[1])
        mode = self.spec.get("process_mode", "separate")
        if role == "router" and mode == "serve":
            return
        args = [str(self.binary), "serve" if mode == "serve" else role, "--config", str(self.path),
                "--listen", self.urls[role].removeprefix("http://")]
        if mode == "serve":
            args += ["--router-listen", self.urls["router"].removeprefix("http://")]
        if self.spec.get("admission_ipc", False):
            require(mode == "separate", "IPC requires separate processes")
            if role == "adapter":
                require("router" in self.processes and self.processes["router"].poll() is None, "start router first")
                self.check_socket()
            args += ["--admission-dir", str(self.admission_dir)]
        identity = {"user": self.uid, "group": self.gid, "extra_groups": []} if os.geteuid() == 0 else {}
        process = subprocess.Popen(args,
                                   env=self.env, cwd=str(self.path.parent), stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **identity)
        self.processes[role] = process
        deadline = time.monotonic() + 8
        while process.poll() is None and time.monotonic() < deadline:
            try:
                code, _ = http("GET", self.urls[role] + "/healthz", timeout=.5)
                if code == 200:
                    if self.spec.get("admission_ipc") and role == "router":
                        self.check_socket()
                    return
            except OSError:
                pass
            time.sleep(.05)
        raise AssertionError("owned shim process not ready")

    def check_socket(self):
        private_directory(self.admission_dir, self.uid)
        st = (self.admission_dir / "admission.sock").lstat()
        require(stat.S_ISSOCK(st.st_mode) and st.st_uid == self.uid and stat.S_IMODE(st.st_mode) == 0o600,
                "private owned 0600 IPC socket required")

    def start_all(self):
        roles = ("router", "adapter") if self.spec.get("admission_ipc") else ("adapter", "router")
        for role in roles:
            self.start(role)

    def restart_adapter(self):
        old = self.processes["adapter"]
        stop(old)
        self.start("adapter")
        require(self.processes["adapter"].pid != old.pid, "adapter was not replaced")

    def close(self):
        for role in ("adapter", "router"):
            if role in self.processes:
                stop(self.processes[role])


@contextmanager
def lost_response_relay(adapter_url, key, prefix="/compat/e2b"):
    """Drop exactly one successful client-facing create response, without replay."""
    state = {"requests": 0, "upstream_status": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.connection.settimeout(12)
            state["requests"] += 1
            if state["requests"] != 1 or self.path != prefix + "/v2/sandboxes":
                self.send_error(400)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                require(0 < length <= 65536, "relay request bound")
                body = self.rfile.read(length)
                require(len(body) == length, "relay truncated request")
                code, _ = http("POST", adapter_url + "/v2/sandboxes",
                               {"X-API-KEY": key, "Content-Type": "application/json"}, body, timeout=60)
                state["upstream_status"] = code
            except Exception as exc:
                state["error_type"] = type(exc).__name__
            finally:
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = False
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port) + prefix, state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def preflight(spec, results):
    require(platform.system() == "Linux" and platform.machine() in {"x86_64", "amd64"}, "Linux/amd64 required")
    require(os.access("/dev/kvm", os.R_OK | os.W_OK), "accessible KVM required")
    require(version("e2b") == SDK_VERSION, "pinned SDK required")
    require(os.environ.get("E10_NATIVE_API_KEY"), "native credential required")
    spec["native_url"] = loopback_url(spec["native_url"])
    require(spec.get("compat_prefix", "/compat/e2b") in {"/compat/e2b", "/compat/e2b/"}, "fixed scoped prefix")
    require(spec.get("process_mode", "separate") in {"separate", "serve"}, "process mode")
    uid, gid = process_identity(spec)
    require(type(spec.get("admission_ipc", False)) is bool and
            not (spec.get("admission_ipc") and spec.get("process_mode") == "serve"), "IPC topology")
    ports = spec.get("listen_ports", {})
    require(isinstance(ports, dict) and set(ports) <= {"adapter", "router"}, "listener map")
    require(all(type(port) is int and 1024 <= port <= 65535 for port in ports.values()) and
            len(set(ports.values())) == len(ports), "distinct unprivileged listener ports")
    if spec.get("process_mode") == "serve" or spec.get("tls"):
        require(set(ports) == {"adapter", "router"}, "fixed dual listeners required")
    tls = spec.get("tls")
    if tls:
        require(set(tls) == {"api_url", "sandbox_url", "ca_file"}, "TLS inputs")
        for key in ("api_url", "sandbox_url"):
            parsed = urlsplit(tls[key])
            require(parsed.scheme == "https" and parsed.hostname and
                    not (parsed.username or parsed.password or parsed.query or parsed.fragment), "trusted HTTPS endpoint")
            require(parsed.path.rstrip("/") == ("/compat/e2b" if key == "api_url" else ""), "TLS endpoint path")
        require(Path(tls["ca_file"]).is_absolute(), "absolute public CA bundle")
        ssl.create_default_context(cafile=tls["ca_file"])  # Invalid bundles fail before allocation.
        os.environ["SSL_CERT_FILE"] = tls["ca_file"]
    identifier(spec["native_template_id"])
    identifier(spec["namespace"])
    require(re.fullmatch(r"kind-[a-z0-9-]{1,60}", spec["context"]), "dedicated kind context required")
    require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", spec["default_user"]), "default user required")
    nodes = spec["runtime_nodes"]
    require(isinstance(nodes, list) and 1 <= len(nodes) <= 8 and len(set(nodes)) == len(nodes), "bounded runtime node list")
    for node in nodes:
        identifier(node)
    require(spec["cache_state"] in {"cold", "hot"}, "explicit cache state required")
    expected_cache = os.environ.get("E10_EXPECTED_CACHE_STATE")
    require(expected_cache is None or spec["cache_state"] == expected_cache, "CI cache state mismatch")
    require(Path(spec["shim_binary"]).is_absolute() and os.access(spec["shim_binary"], os.X_OK), "shim binary required")
    require(re.fullmatch(r"[0-9a-f]{64}", spec["shim_sha256"]) and
            digest(spec["shim_binary"]) == spec["shim_sha256"], "shim digest mismatch")
    versions = spec["versions"]
    fields = {"opensandbox_commit", "native_server_commit", "fast_sandbox_commit", "envd_commit",
              "envd_version", "envd_sha256", "template_digest", "host_kernel", "firecracker_version"}
    require(set(versions) == fields, "complete version combination required")
    for key, value in versions.items():
        pattern = r"[0-9a-f]{40}" if key.endswith("_commit") else r"[0-9a-f]{64}" if key.endswith(("_sha256", "_digest")) else r"[0-9A-Za-z._+ -]{1,100}"
        require(isinstance(value, str) and re.fullmatch(pattern, value) and value.lower() not in {"unknown", "unverified"}, "invalid version field")
    require(versions["envd_version"] == "0.8.0" and
            versions["envd_commit"] == "f32ee8a2a50052f32e3632ceb451111a98dd5104", "pinned envd required")
    profile_max = spec["timeout_max_seconds"]
    require(type(profile_max) is int and 300 <= profile_max < 86400, "invalid shim profile timeout maximum")
    path = Path(spec["native_timeout_receipt"])
    require(path.is_absolute(), "absolute native timeout receipt required")
    receipt = load_json(path)
    require(receipt["server_sha"] == versions["native_server_commit"] and
            isinstance(receipt["config_mount"], str) and Path(receipt["config_mount"]).is_absolute(),
            "native timeout receipt must identify server and mounted configuration")
    setting = receipt["server.max_sandbox_timeout_seconds"]
    present, maximum = setting["present"], setting["value_seconds"]
    require(type(present) is bool and (present and type(maximum) is int and maximum > 0 or
                                      not present and maximum is None), "invalid native timeout configuration")
    results.data["timeout_policy"] = {"profile_max_seconds": profile_max, "native_setting_present": present,
                                      "native_max_seconds": maximum, "receipt_sha256": digest(path)}
    require(maximum is None or maximum >= 300, "native limit incompatible with omitted 300-second default")
    require(maximum is None or profile_max <= maximum, "profile maximum exceeds native limit")
    evidence = {}
    for key in ("cache_receipt", "version_receipt"):
        require(Path(spec[key]).is_absolute() and Path(spec[key]).stat().st_size > 0, "receipt required")
        evidence[key + "_sha256"] = digest(spec[key])
    results.data.update(versions={"operator_supplied": versions, "evidence": evidence},
                        first_create_cache_state={"operator_supplied": spec["cache_state"]},
                        native_template_id=spec["native_template_id"],
                        measured_shim_sha256=spec["shim_sha256"])
    results.data.update(process_mode=spec.get("process_mode", "separate"), tls_supplied=bool(tls),
                        tls_ca_sha256=digest(tls["ca_file"]) if tls else None,
                        python_version=platform.python_version())
    results.data.update(process_identity={"uid": uid, "gid": gid, "trust": "operator_declared_dedicated"},
                        admission_transport="unix-ipc" if spec.get("admission_ipc") else
                        "shared-memory" if spec.get("process_mode") == "serve" else "independent-memory")


def public_file(sandbox, path, token="own"):
    headers = dict(sandbox.connection_config.sandbox_headers)
    if token is None:
        headers.pop("X-Access-Token", None)
    elif token != "own":
        headers["X-Access-Token"] = token
    return http("GET", sandbox.envd_api_url.rstrip("/") + "/files?" + urlencode({"path": path}), headers)


def route_absent(sandbox, path, expected=404, trigger=None, *, native_observer=None, admission_closed=False, details=None):
    require(expected in {404, 503} and type(admission_closed) is bool, "route observation policy")
    started = time.monotonic()
    observations = []
    detail = details if details is not None else {}
    detail.update(observations=observations, access_revocation="UNKNOWN", route_absence="UNKNOWN", native_state="UNKNOWN")
    while True:
        code, _ = public_file(sandbox, path)
        observation = {"http": code, "elapsed_s": round(time.monotonic() - started, 3)}
        if native_observer is not None:
            try:
                native = native_observer()
                require(set(native) == {"native_http", "native_state"} and type(native["native_http"]) is int and
                        native["native_state"] in {"UNKNOWN", "PRESENT", "ABSENT", "TERMINATED"}, "native observation shape")
                require(native["native_state"] == "UNKNOWN" or native["native_http"] ==
                        (404 if native["native_state"] == "ABSENT" else 200), "native observation consistency")
                observation.update(native)
            except RunInterrupted:
                raise
            except Exception as exc:
                observation.update(native_state="UNKNOWN", observer_error_type=type(exc).__name__)
        observations.append(observation)
        detail.update(final_http=code, native_state=observation.get("native_state", "UNKNOWN"),
                      native_http=observation.get("native_http"))
        if trigger is not None:
            observations[-1]["after_trigger_s"] = round(time.monotonic() - trigger, 3)
        if code == 404:
            detail.update(access_revocation="CONFIRMED", route_absence="CONFIRMED", denial_basis="public_404")
            return detail
        if code == 503 and (admission_closed or detail["native_state"] in {"ABSENT", "TERMINATED"}):
            detail.update(access_revocation="CONFIRMED", denial_basis="confirmed_admission_close" if admission_closed else "authoritative_native_state")
            return detail
        require(code in {200, 503} and time.monotonic() - started < 5, "old public route not revoked")
        time.sleep(.25)


class Stream:
    """A normal SDK command stream whose natural completion is outside the test window."""
    def __init__(self, sandbox):
        self.ready, self.finished = Event(), Event()
        self.details, self.prefix = {}, ""

        def stdout(chunk):
            self.prefix = (self.prefix + chunk)[-64:]
            if "e10-stream-start\n" in self.prefix:
                self.ready.set()

        def run():
            try:
                result = sandbox.commands.run("printf 'e10-stream-start\\n'; sleep 180", on_stdout=stdout, timeout=150)
                self.details["exit_code"] = result.exit_code
            except Exception as exc:
                self.details["error_type"] = type(exc).__name__
            finally:
                self.finished_at = time.monotonic()
                self.finished.set()

        self.thread = Thread(target=run, daemon=True)
        self.started = time.monotonic()
        self.thread.start()
        require(self.ready.wait(10) and not self.finished.is_set(), "live SDK stream control required")

    def closed(self, trigger=None):
        started = time.monotonic()
        self.thread.join(timeout=10)
        require(self.finished.is_set() and self.details.get("error_type") != "TimeoutException" and
                time.monotonic() - self.started < 140, "stream close not proven before its own timeout")
        require(trigger is None or self.finished_at >= trigger, "stream closed before lifecycle trigger")
        return {"observed_close_wait_s": round(time.monotonic() - started, 3),
                "stream_lifetime_s": round(self.finished_at - self.started, 3),
                "close_after_trigger_s": round(self.finished_at - (trigger or self.started), 3), **self.details}


def external_receipts(spec, results):
    """Validate structure/binding, retain external claims for review; never import PASS."""
    requirements = {
        "native-create-response-loss": {"forwarded-create", "response-dropped", "runtime-released"},
        "native-delete-response-loss": {"forwarded-delete", "response-dropped", "runtime-released"},
        "observer-failure": {"observer-unavailable", "route-rejected", "observer-recovered"},
    }
    inputs = spec["external_receipts"]
    require(isinstance(inputs, dict) and 0 < len(inputs) <= len(requirements) and
            all(case in requirements and Path(path).is_absolute() for case, path in inputs.items()),
            "external case/path not authorized")
    deadline = time.monotonic() + 30
    while not all(Path(path).is_file() for path in inputs.values()):
        require(time.monotonic() < deadline, "external receipt publication deadline")
        time.sleep(0.25)
    for case, path in inputs.items():
        receipt = load_json(path)
        required = {"schema", "case", "run", "shim_sha256", "process_mode", "observations"}
        require(set(receipt) == required and receipt["schema"] == "e10a-external-v1", "external receipt schema")
        require(receipt["case"] == case and receipt["run"] == results.data["run"] and
                receipt["shim_sha256"] == spec["shim_sha256"] and
                receipt["process_mode"] == spec.get("process_mode", "separate"), "external receipt identity")
        observations = receipt["observations"]
        require(isinstance(observations, list) and 1 <= len(observations) <= 100, "bounded observations")
        previous = -1
        for row in observations:
            require(set(row) == {"elapsed_s", "event", "http", "id", "uid", "count"}, "observation fields")
            require(type(row["elapsed_s"]) in {int, float} and previous <= row["elapsed_s"] <= 1800, "event order")
            previous = row["elapsed_s"]
            require(row["event"] in {"forwarded-create", "forwarded-delete", "response-dropped", "observer-unavailable",
                                     "observer-recovered", "route-rejected", "runtime-released"}, "event name")
            require(type(row["http"]) is int and 100 <= row["http"] <= 599 and type(row["count"]) is int and
                    0 <= row["count"] <= 100 and re.fullmatch(r"[a-f0-9-]{36}", row["uid"]), "event values")
            identifier(row["id"])
            if row["event"].startswith("forwarded-"):
                require(row["count"] == 1 and row["http"] in {201, 202, 204}, "one accepted mutation, no replay")
            if row["event"] in {"observer-unavailable", "route-rejected"}:
                require(row["http"] == 503, "unknown-state rejection")
        require(requirements[case] <= {row["event"] for row in observations}, "missing case-specific observations")
        results.data.setdefault("external_evidence", {})[case] = {
            "sha256": digest(path), "events": observations, "assessment": "structure_only_independent_review_required"}
    results.save()


def functional(spec, results, pair, native, Sandbox, *, cleanup_alarm=False):
    prefix = spec.get("compat_prefix", "/compat/e2b").rstrip("/")
    api = pair.urls["adapter"] + prefix
    tls = spec.get("tls")
    options = dict(template="base", api_url=tls["api_url"] if tls else api,
                   sandbox_url=tls["sandbox_url"] if tls else pair.urls["router"],
                   api_key=pair.env["E10_ADAPTER_KEY"], retries=0, http_version="1.1", request_timeout=60)
    attempted = []
    home = "/root" if spec["default_user"] == "root" else "/home/" + spec["default_user"]

    def create(case, ttl=None, **overrides):
        attempted.append(case)
        kwargs = dict(options, **overrides, metadata=native.metadata(case))
        if ttl is not None:  # Omitted means absent from SDK kwargs, including for default tests.
            kwargs["timeout"] = ttl
        return Sandbox.create(**kwargs)

    def raw(case, body, expected, path="/v2/sandboxes", headers=None):
        attempted.append(case)
        payload = {"templateID": "base", "metadata": native.metadata(case), **body}
        code, response = http("POST", api + path, {"X-API-KEY": pair.env["E10_ADAPTER_KEY"],
                              "Content-Type": "application/json", **(headers or {})}, json.dumps(payload).encode(), 60)
        require(code == expected, "raw create status")
        return json.loads(response) if response else None

    def interval(ident, case, expected):
        uid = native.running(ident, case)
        code, item = native.call("GET", "/sandboxes/" + identifier(ident))
        require(code == 200, "native interval observation")
        seconds = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        actual = seconds(item["expiresAt"]) - seconds(item["createdAt"])
        require(abs(actual - expected) <= 1, "unclamped native interval")
        return {"sandbox_id": ident, "cr_uid": uid, "native_interval_s": actual}

    def reject(case, body, **kwargs):
        with results.case(case) as detail:
            raw(case, body, 400, **kwargs)
            records = native.discover(case)
            detail.update(http=400, observed_allocations=len(records), scope="raw")
            require(not records, "rejected request allocated")

    def release(ident, uid, node):
        started = time.monotonic()
        while True:
            if native.absent(ident) and native.runtime_paths_absent(node, uid) and native.vmm_absent(node, uid):
                return {"release_s": round(time.monotonic() - started, 3), "cr_uid": uid,
                        "runtime_uid_paths_absent": True, "vmm_absent": True}
            require(time.monotonic() - started < 60, "resource release observation budget")
            time.sleep(.5)

    try:
        # A failed request never suppresses another independently correlated request.
        for case, value in (("raw-null", None), ("raw-bool", True), ("raw-float", 60.0), ("raw-fractional", 60.5),
                            ("raw-string", "60"), ("raw-negative", -1), ("raw-zero", 0),
                            ("raw-one", 1), ("raw-59", 59), ("raw-above-limit", spec["timeout_max_seconds"] + 1)):
            reject(case, {"timeout": value})
        reject("unsupported-options", {"autoPause": True})
        reject("idempotency", {"timeout": 60}, headers={"Idempotency-Key": "e10-unsupported"})
        for auth in ("missing", "wrong"):
            case = "credential-" + auth
            with results.case(case) as detail:
                attempted.append(case)
                headers = {} if auth == "missing" else {"X-API-KEY": "e10-invalid"}
                code, _ = http("POST", api + "/v2/sandboxes", headers,
                               json.dumps({"templateID": "base", "metadata": native.metadata(case)}).encode())
                require(code == 401 and not native.discover(case), "credential rejection without allocation")
                detail["http"] = code
        for label, body, ttl in (("raw-default", {}, 300), ("raw-sixty", {"timeout": 60}, 60)):
            with results.case(label) as detail:
                started = time.monotonic()
                response = raw(label, body, 201)
                ident = identifier(response["sandboxID"])
                detail.update(interval(ident, label, ttl))
                detail.update(create_elapsed_s=round(time.monotonic() - started, 3),
                              cache_state=spec["cache_state"] if label == "raw-default" else "unclassified")
                if label == "raw-sixty":
                    native.delete(ident)
                    native.wait_absent(ident, 60)
            if label == "raw-default" and results.data["cases"][label]["result"] == "PASS":
                with results.case("path-families") as path_result:
                    code, _ = http("DELETE", api + "/sandboxes/" + ident, {"X-API-KEY": pair.env["E10_ADAPTER_KEY"]})
                    path_result.update(create_http=201, delete_http=code, sandbox_id=ident,
                                       methods=["POST /compat/e2b/v2/sandboxes", "DELETE /compat/e2b/sandboxes/{id}"])
                    require(code == 204, "scoped compat delete failed")
                    native.wait_absent(ident, 60)
        for label, ttl in (("sdk-default", None), ("sdk-sixty", 60)):
            with results.case(label) as detail:
                sandbox = create(label, ttl)
                detail.update(interval(sandbox.sandbox_id, label, 300 if ttl is None else ttl), scope="sdk")
                require(sandbox.kill() is True, "SDK kill acceptance")
                native.wait_absent(sandbox.sandbox_id, 60)
                with results.case("repeat-delete") as repeated:
                    require(sandbox.kill() is False, "repeated SDK kill result")
                    repeated["returned"] = False
        if spec.get("compat_prefix", "").endswith("/"):
            with results.case("trailing-prefix"):
                require(results.data["cases"]["sdk-default"]["result"] == "PASS", "trailing configuration not exercised")
        for label, ttl in (("sdk-zero", 0), ("sdk-one", 1), ("sdk-59", 59),
                           ("sdk-above-limit", spec["timeout_max_seconds"] + 1)):
            with results.case(label) as detail:
                try:
                    create(label, ttl)
                except Exception as exc:
                    require(getattr(exc, "status_code", None) == 400 or type(exc).__name__ == "InvalidArgumentException",
                            "expected SDK invalid argument")
                    detail.update(error_type=type(exc).__name__, scope="sdk")
                else:
                    raise AssertionError("SDK invalid TTL accepted")
                require(not native.discover(label), "SDK rejection allocated")
        with results.case("unsupported") as detail:
            statuses = []
            for method, path, body in (("GET", "/v2/sandboxes", None), ("GET", "/sandboxes/missing", None),
                     ("POST", "/v2/sandboxes/missing/connect", b"{}"), ("POST", "/sandboxes/missing/pause", b"{}"),
                     ("POST", "/sandboxes/missing/timeout", b'{"timeout":60}')):
                code, _ = http(method, api + path, {"X-API-KEY": pair.env["E10_ADAPTER_KEY"]}, body)
                statuses.append(code)
            detail["statuses"] = statuses
            require(statuses == [501] * 5, "explicit unsupported responses")
        with results.case("no-root-routes") as detail:
            statuses = [http("GET", pair.urls["adapter"] + path)[0] for path in ("/sandboxes", "/v2/sandboxes")]
            require(statuses == [404, 404], "root E2B routes must be absent")
            detail["statuses"] = statuses

        # SDK command/file checks are separate; only trusted TLS executions enter T3.
        a = None
        with results.case("first-sdk-loop") as detail:
            started = time.monotonic()
            a = create("first", 300)
            detail.update(interval(a.sandbox_id, "first", 300), create_elapsed_s=round(time.monotonic() - started, 3),
                          cache_state="unclassified", transport="tls" if tls else "loopback-http")
        if a is not None:
            directory = home + "/" + native.run
            path = directory + "/roundtrip.txt"
            if tls:
                from e2b import CommandExitException, TimeoutException
                with results.case("tls-sdk") as detail:
                    require(a.envd_api_url.startswith("https://"), "SDK envd must use TLS")
                    require(a.commands.run("printf e10-tls").stdout == "e10-tls", "authenticated TLS command")
                    detail["ca_sha256"] = digest(tls["ca_file"])
                with results.case("stdout-stderr"):
                    command = a.commands.run("printf e10-out; printf e10-err >&2")
                    require((command.stdout, command.stderr, command.exit_code) == ("e10-out", "e10-err", 0), "command result")
                with results.case("nonzero"):
                    try:
                        a.commands.run("exit 23")
                    except CommandExitException as exc:
                        require(exc.exit_code == 23, "exit status")
                    else:
                        raise AssertionError("nonzero exit not reported")
                with results.case("command-timeout"):
                    try:
                        a.commands.run("sleep 5", timeout=1)
                    except TimeoutException:
                        pass
                    else:
                        raise AssertionError("command timeout not reported")
                with results.case("private-directory"):
                    command = a.commands.run("umask 077; mkdir '" + directory + "'; stat -c '%a %U' '" + directory + "'")
                    require(command.exit_code == 0 and command.stdout.strip() == "700 " + spec["default_user"], "directory permissions")
                with results.case("text"):
                    a.files.write(path, "e10 text α\n")
                    require(a.files.read(path) == "e10 text α\n", "text roundtrip")
                with results.case("overwrite"):
                    a.files.write(path, "replacement")
                    require(a.files.read(path) == "replacement", "overwrite")
                with results.case("binary") as detail:
                    payload = bytes(range(256)) * 4096
                    a.files.write(directory + "/binary", payload)
                    require(bytes(a.files.read(directory + "/binary", format="bytes")) == payload, "binary roundtrip")
                    detail["bytes"] = len(payload)  # A normal 1 MiB transfer does not prove enforced size limits.
                with results.case("missing-path"):
                    try:
                        a.files.read(directory + "/missing")
                    except Exception as exc:
                        require(type(exc).__name__ in {"NotFoundException", "FileNotFoundException"}, "SDK missing path error")
                    else:
                        raise AssertionError("missing path accepted")
            with results.case("adapter-restart") as detail:
                restart_path = home + "/" + native.run + "-restart"
                a.files.write(restart_path, "same-instance")
                before = native.running(a.sandbox_id, "first")
                detail.update(sandbox_id=a.sandbox_id, cr_uid=before, process_mode=spec.get("process_mode", "separate"))
                pair.restart_adapter()
                code, _ = public_file(a, restart_path)
                native_code, item = native.call("GET", "/sandboxes/" + identifier(a.sandbox_id))
                detail.update(http=code, native_http=native_code,
                              native_state=item["status"]["state"] if item else "Absent",
                              same_cr_uid=native.cr_uid(a.sandbox_id) == before)
                require(a.files.read(restart_path) == "same-instance" and code == 200 and
                        native.running(a.sandbox_id, "first") == before, "post-restart existing instance")

        allocations = []
        with results.case("two-instances") as detail:
            for case in ("auth-a", "auth-b"):
                sandbox = create(case, 120)
                uid = native.running(sandbox.sandbox_id, case)
                path = home + "/" + native.run + "-auth"
                sandbox.files.write(path, case)
                allocations.append((sandbox, uid, path, case))
            left, right = allocations
            require(left[0].sandbox_id != right[0].sandbox_id and left[1] != right[1], "distinct allocations")
            tokens = [row[0].connection_config.sandbox_headers["X-Access-Token"] for row in allocations]
            require(all(tokens) and tokens[0] != tokens[1], "distinct credentials")
            require(all(row[0].files.read(row[2]) == row[3] for row in allocations), "independent contents")
            detail.update(ids=[row[0].sandbox_id for row in allocations], uids=[row[1] for row in allocations])
        if len(allocations) == 2:
            with results.case("public-token-denials") as detail:
                statuses = []
                for index, (sandbox, uid, path, payload) in enumerate(allocations):
                    require(public_file(sandbox, path) == (200, payload.encode()), "valid token control")
                    other = allocations[1-index][0].connection_config.sandbox_headers["X-Access-Token"]
                    for token in (None, "e10-invalid", other):
                        statuses.append(public_file(sandbox, path, token)[0])
                    require(public_file(sandbox, path) == (200, payload.encode()), "valid token post-control")
                detail["statuses"] = statuses
                require(statuses == [401] * 6, "explicit token rejection")

        # Each lifecycle scenario allocates its own instance, even after earlier failures.
        for mode in ("sdk-delete", "native-delete", "expiry"):
            sandbox, uid, node, stream, trigger = None, None, None, None, None
            setup = "expiry" if mode == "expiry" else mode
            with results.case(setup) as detail:
                sandbox = create(mode, 60 if mode == "expiry" else 120)
                uid = native.running(sandbox.sandbox_id, mode)
                node = native.locate_runtime(uid)
                require(not native.vmm_absent(node, uid), "running VMM positive control")
                path = home + "/" + native.run + "-" + mode
                sandbox.files.write(path, "live")
                require(public_file(sandbox, path) == (200, b"live"), "existing public file control")
                with results.case(mode + "-stream-control"):
                    stream = Stream(sandbox)
                trigger = time.monotonic()
                detail.update(sandbox_id=sandbox.sandbox_id, cr_uid=uid)
                if mode == "sdk-delete":
                    accepted = sandbox.kill()
                    returned_at = time.monotonic()
                    closed_at_return = bool(stream and stream.finished.is_set() and stream.finished_at <= returned_at)
                    detail.update(returned=accepted, response_s=round(returned_at - trigger, 3))
                    require(accepted is True, "kill acceptance")
                    with results.case("sdk-delete-synchronous-close") as synchronous:
                        synchronous["finished_at_response"] = closed_at_return
                        require(closed_at_return, "stream must finish before kill returns")
                elif mode == "native-delete":
                    native.delete(sandbox.sandbox_id)
                    detail["response_s"] = round(time.monotonic() - trigger, 3)
                else:
                    detail.update(native.wait_expired(sandbox.sandbox_id, uid, node))
            if sandbox is None or uid is None or node is None or trigger is None:
                continue
            # A stream failure cannot suppress route observation or resource checks.
            with results.case(mode + "-route") as detail:
                shared = spec.get("process_mode") == "serve" or spec.get("admission_ipc", False)
                confirmed = mode == "sdk-delete" and shared and results.data["cases"]["sdk-delete"]["result"] == "PASS" and results.data["cases"]["sdk-delete-synchronous-close"]["result"] == "PASS"
                route_absent(sandbox, path, trigger=trigger, native_observer=lambda: native.existence(sandbox.sandbox_id, uid),
                             admission_closed=confirmed, details=detail)
            if stream is not None:
                with results.case(mode + "-stream-close") as detail:
                    detail.update(stream.closed(trigger))
            if mode != "expiry":
                with results.case(mode + "-release") as detail:
                    detail.update(release(sandbox.sandbox_id, uid, node))
            else:
                with results.case("expiry-record-cleanup") as detail:
                    native.delete(sandbox.sandbox_id)
                    detail["catalog_absence_s"] = native.wait_absent(sandbox.sandbox_id, 60)

        orphan, uid, node = None, None, None
        with results.case("lost-response-single-create") as detail:
            with lost_response_relay(api, pair.env["E10_ADAPTER_KEY"], prefix) as (url, state):
                try:
                    create("lost", 60, api_url=url)
                except Exception as exc:
                    detail["sdk_error_type"] = type(exc).__name__
                else:
                    raise AssertionError("lost response unexpectedly succeeded")
            detail.update(forwarded_creates=state["requests"], upstream_status=state["upstream_status"])
            require(state["requests"] == 1 and state["upstream_status"] == 201, "one allocated create")
            records = native.discover("lost")
            require(len(records) == 1, "one lost-response allocation")
            orphan = records[0]["id"]
            uid = native.running(orphan, "lost")
            node = native.locate_runtime(uid)
            require(not native.vmm_absent(node, uid), "lost-create running VMM positive control")
            detail.update(sandbox_id=orphan, cr_uid=uid)
        if orphan and uid and node:
            with results.case("lost-response-product-cleanup") as detail:
                detail.update(native.wait_expired(orphan, uid, node, "lost"))
                detail["owner"] = "native_finite_ttl"
            with results.case("lost-response-record-cleanup") as detail:
                native.delete(orphan)
                detail["catalog_absence_s"] = native.wait_absent(orphan, 60)
    finally:
        # Capture product failure first. Operator deletion never upgrades it.
        if cleanup_alarm:
            signal.alarm(180)
        with results.case("operator-cleanup") as detail:
            errors, discovered = [], set(native.owned)
            for case in set(attempted):
                try:
                    discovered.update(item["id"] for item in native.discover(case))
                except RunInterrupted:
                    raise
                except Exception as exc:
                    errors.append(type(exc).__name__)
            cleaned = []
            for ident in sorted(discovered | native.owned):
                try:
                    native.delete(ident)
                    native.wait_absent(ident, 60)
                    cleaned.append(ident)
                except RunInterrupted:
                    raise
                except Exception as exc:
                    errors.append(type(exc).__name__)
            detail.update(confirmed_absent_ids=cleaned, error_types=errors)
            require(not errors, "operator cleanup incomplete")
        if spec.get("external_receipts", {}) != {}:
            with results.case("external-receipts") as detail:
                external_receipts(spec, results)
                detail["receipt_count"] = len(spec["external_receipts"])
        else:
            results.data["cases"]["external-receipts"].update(reason="no_external_receipts", receipt_count=0)
            results.save()


def main(argv=None):
    if os.environ.get("E2B_COMPAT_VERIFY") != "1":
        print("NOT_RUN: E2B real-backend verification disabled")
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False)
    results = Results(args.output)
    results.save()
    pair = None

    def deadline(signum, frame):
        raise RunInterrupted("run deadline or termination")

    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGTERM, deadline)
    signal.signal(signal.SIGINT, deadline)
    signal.alarm(900)
    try:
        with results.case("preflight"):
            spec = load_json(args.spec)
            preflight(spec, results)
        if results.data["cases"]["preflight"]["result"] != "PASS":
            return 1
        with results.case("static-audit-inputs") as detail:
            files = spec["audit_files"]
            require(isinstance(files, list) and 1 <= len(files) <= 10, "nonsecret audit files required")
            require(all(Path(path).is_absolute() and Path(path).stat().st_size > 0 for path in files), "audit input required")
            detail.update(file_sha256=[digest(path) for path in files], assessment="content_requires_operator_review")
        os.environ["E2B_CONNECTION_RETRIES"] = "0"
        os.environ["NO_PROXY"] = os.environ["no_proxy"] = "*"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            os.environ.pop(name, None)
        # Import only after explicit opt-in and preflight; never monkeypatch SDK.
        from e2b import Sandbox
        with tempfile.TemporaryDirectory(prefix="e10-", dir=Path("/tmp").resolve()) as temp:
            pair = Pair(spec, results.data["run"], Path(temp))
            try:
                pair.start_all()
                native = Native(spec, results.data["run"])
                functional(spec, results, pair, native, Sandbox, cleanup_alarm=True)
            finally:
                pair.close()
    except Exception as exc:
        # A setup error outside an active case must still fail the run.
        results.data["runner_error_type"] = type(exc).__name__
        results.data["cases"]["preflight"].setdefault("runner_error_type", type(exc).__name__)
        if not any(item["result"] == "FAIL" for item in results.data["cases"].values()):
            results.data["cases"]["preflight"]["result"] = "FAIL"
    finally:
        signal.alarm(0)
        results.save()
    for name, detail in results.data["cases"].items():
        print(name + ": " + detail["result"], flush=True)
    return {"PASS": 0, "FAIL": 1, "NOT_RUN": 2}[results.data["result"]]


if __name__ == "__main__":
    raise SystemExit(main())
