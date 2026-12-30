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
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import tempfile
from threading import Event, Thread
from typing import NamedTuple
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

# Isolated Python excludes the script directory. Only expose it for the sibling helper.
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from e2b_evidence import (CheckFailed, LIMIT, Results, RunInterrupted, digest, external_receipts,
                              identifier, load_json, preflight, require, sdk_identity)
finally:
    sys.path.pop(0)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(method, url, headers=None, data=None, timeout=10, dates=None):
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
        if response.status == 503 and method in {"POST", "DELETE"} and urlsplit(url).path.startswith("/compat/e2b/"):
            require(response.headers.get_all("Should-Retry") == ["false"], "ambiguous mutation requires Should-Retry false")
        if dates is not None:
            dates.extend(response.headers.get_all("Date", []))
        return response.status, body


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def clock_bounds(dates, sent, received, rtt):
    # HTTP Date has one-second resolution. Bound offset rather than treating it as a precise timestamp.
    require(len(dates) == 1, "single native Date required")
    try:
        stamp = parsedate_to_datetime(dates[0])
    except (TypeError, ValueError, OverflowError):
        raise CheckFailed("invalid native Date") from None
    require(stamp.tzinfo and stamp.utcoffset().total_seconds() == 0, "UTC Date required")
    require(0 <= rtt <= .25 and abs(received - sent - rtt) <= .05, "native clock sample unreliable")
    lower, upper = stamp.timestamp() - received, stamp.timestamp() + 1 - sent
    # A single bucket may straddle the limit. Enforce both endpoints after intersection.
    require(lower <= 1.25 and upper >= -1.25, "native clock offset")
    return lower, upper


class ExpiryWindow(NamedTuple):
    earliest: float
    latest: float
    nominal: float  # Uncorrected local mapping, only for clock-step detection.

    @property
    def uncertainty(self):
        return self.latest - self.earliest


def remaining_at_create_return(expires_at, returned, dates, sent, received, mono_sent, mono_received):
    result = {"remaining_lifetime_at_create_return_lower_s": None,
              "remaining_lifetime_at_create_return_upper_s": None,
              "remaining_lifetime_estimate_reason": "native_clock_unreliable"}
    if len(dates) != 1:
        result["remaining_lifetime_estimate_reason"] = "native_date_unavailable"
        return result
    try:
        lower, upper = clock_bounds(dates, sent, received, mono_received - mono_sent)
        require(-1.25 <= lower <= upper <= 1.25, "native clock offset")
        delay = mono_received - returned["monotonic"]
        require(0 <= mono_sent - returned["monotonic"] <= delay <= 900 and
                abs(received - returned["wall"] - delay) <= .05,
                "runner clock moved after create")
        result["remaining_lifetime_estimate_reason"] = "expiration_unusable"
        end = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        require(end.tzinfo is not None, "expiration timezone required")
        stamp = parsedate_to_datetime(dates[0]).timestamp()
        minimum = end.timestamp() - (stamp + 1) + mono_sent - returned["monotonic"]
        maximum = end.timestamp() - stamp + mono_received - returned["monotonic"]
        require(math.isfinite(minimum) and math.isfinite(maximum) and 0 <= minimum <= maximum <= 3600,
                "remaining lifetime estimate unavailable")
    except (CheckFailed, KeyError, TypeError, ValueError, OverflowError):
        return result
    result.update(remaining_lifetime_at_create_return_lower_s=math.floor(minimum * 1000) / 1000,
                  remaining_lifetime_at_create_return_upper_s=math.ceil(maximum * 1000) / 1000,
                  native_clock_sample_after_create_s=round(delay, 3),
                  remaining_lifetime_estimate_reason="estimated_from_later_native_read")
    return result


class Native:
    def __init__(self, spec, run):
        self.spec, self.run = spec, run
        self.headers = {"OPEN-SANDBOX-API-KEY": os.environ["E10_NATIVE_API_KEY"]}
        self.adapter_id = run
        self.owned = set()

    def call(self, method, path, dates=None):
        code, raw = http(method, self.spec["native_url"] + path, self.headers, dates=dates)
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
        raise CheckFailed("native list page limit")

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

    def observe_absence(self, node, script, *args):
        require(node in self.spec["runtime_nodes"], "unconfigured runtime node")
        result = subprocess.run(["docker", "exec", node, "sh", "-c", script, "e10-observer", *args],
                                capture_output=True, timeout=8)
        require(not result.stderr and result.returncode in {0, 42}, "runtime observer failed")
        return result.returncode == 0

    def runtime_paths_absent(self, node, uid, absent=True):
        require(re.fullmatch(r"[0-9a-f-]{36}", uid), "runtime UID required")
        script = '''[ -x "${1%/*}" ] || exit 2
        [ ! -d "$1" ] || exit 42
        [ ! -e "$1" ] && [ ! -L "$1" ] || exit 2'''
        for suffix in ("sandboxes/" + uid, "jails/firecracker/" + uid[:32]):
            if self.observe_absence(node, script, "/var/lib/fast-sandbox/firecracker/" + suffix) != absent:
                return False
        return True

    def locate_runtime(self, uid):
        nodes = [node for node in self.spec["runtime_nodes"] if self.runtime_paths_absent(node, uid, absent=False)]
        require(len(nodes) == 1, "exactly one node must contain both running UID paths")
        return nodes[0]

    def vmm_absent(self, node, uid):
        require(re.fullmatch(r"[0-9a-f-]{36}", uid), "VMM identity")
        # 42 is reserved for a positive match. Docker errors cannot satisfy this control.
        script = r'''[ -r /proc/1/comm ] || exit 2
        for p in /proc/[0-9]*/cmdline; do
          dir=${p%/cmdline}
          [ -d "$dir" ] || continue
          read -r comm < "$dir/comm" || exit 2
          case "$comm" in firecracker*)
            c=$(tr '\000' ' ' < "$p") || exit 2
            case "$c" in *"$1"*|*"$2"*) exit 42;; esac;; esac
        done
        exit 0'''
        return self.observe_absence(node, script, uid, uid[:32])

    def expiry_deadline(self, ident, case, detail, previous=None):
        dates = []
        start, sent = time.monotonic(), time.time()
        code, item = self.call("GET", "/sandboxes/" + identifier(ident), dates=dates)
        received, now = time.time(), time.monotonic()
        lower, upper = clock_bounds(dates, sent, received, now - start)
        require(code == 200 and item["status"]["state"] == "Running", "premature native termination")
        require(self.own(item, case) == ident, "expiry ownership")
        end = datetime.fromisoformat(item["expiresAt"].replace("Z", "+00:00"))
        created = datetime.fromisoformat(item["createdAt"].replace("Z", "+00:00"))
        require(created.tzinfo and end.tzinfo and abs((end-created).total_seconds() - 60) <= 1, "invalid native expiry")
        require(detail.setdefault("expires_at", end.isoformat()) == end.isoformat(), "native expiration changed")

        # Server time minus runner time is in [lower, upper]. Retain the entire
        # request interval when mapping its one-second Date bucket to monotonic time.
        nominal = now + (end.timestamp() - received)
        earliest = start + (end.timestamp() - sent - upper)
        latest = now + (end.timestamp() - received - lower)
        if previous:
            require(abs(previous.nominal - nominal) <= .05, "runner clock moved during expiry")
            nominal = previous.nominal
            earliest, latest = max(earliest, previous.earliest), min(latest, previous.latest)
        require(now < earliest <= latest and earliest - now <= 61, "invalid native expiry window")
        detail["clock"] = dict(min_offset_s=round(nominal - latest, 6), max_offset_s=round(nominal - earliest, 6),
                               rtt_s=round(now - start, 6), uncertainty_s=round(latest - earliest, 6))
        return ExpiryWindow(earliest, latest, nominal)

    def wait_expired(self, ident, uid, node, window, case="expiry"):
        require(time.monotonic() >= window.latest, "release observation before latest expiry")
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
                now = time.monotonic()
                require(now - window.earliest <= 30, "late physical release")
                return {"convergence_s": round(now - window.latest, 3),
                        "convergence_upper_s": round(now - window.earliest, 3), "native_http": code,
                        "native_state": "Terminated" if code == 200 else "Absent", "cr_retained": cr is not None,
                        "cr_uid": uid, "runtime_uid_paths_absent": True, "vmm_absent": True}
            require(time.monotonic() - window.earliest < 30, "expiry terminal deadline")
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


class Pair:
    def __init__(self, spec, run, temp):
        self.processes, self.urls, self.starts = {}, {}, []
        self.spec, self.run = spec, run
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
        for role, port in spec.get("listen_ports", {}).items():
            self.urls[role] = "http://127.0.0.1:" + str(port)

    def start(self, role):
        if role not in self.urls:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                self.urls[role] = "http://127.0.0.1:" + str(sock.getsockname()[1])
        mode = self.spec.get("process_mode", "separate")
        if role == "router" and mode == "serve":
            return
        args = [self.spec["shim_binary"], "serve" if mode == "serve" else role, "--config", str(self.path),
                "--listen", self.urls[role].removeprefix("http://")]
        if mode == "serve":
            args += ["--router-listen", self.urls["router"].removeprefix("http://")]
        process = subprocess.Popen(args,
                                   env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.processes[role] = process
        deadline = time.monotonic() + 8
        for listener in (("adapter", "router") if mode == "serve" else (role,)):
            entry = dict(role=listener, port=urlsplit(self.urls[listener]).port, pid=process.pid, ready=False)
            self.starts.append(entry)
            while process.poll() is None and time.monotonic() < deadline:
                try:
                    if http("GET", self.urls[listener] + "/healthz", timeout=.5)[0] == 200 and process.poll() is None:
                        entry["ready"] = True
                        break
                except OSError:
                    pass
                time.sleep(.05)
            else:
                entry["exit_code"] = process.poll()
                raise CheckFailed("shim exited" if entry["exit_code"] is not None else "listener readiness timeout")

    def restart_adapter(self):
        old = self.processes["adapter"]
        stop(old)
        self.start("adapter")
        require(self.processes["adapter"].pid != old.pid, "adapter was not replaced")

    def close(self):
        for process in self.processes.values():
            stop(process)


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
                code, response = http("POST", adapter_url + "/v2/sandboxes",
                               {"X-API-KEY": key, "Content-Type": "application/json"}, body, timeout=60)
                state["upstream_status"] = code
                if code == 201:
                    state["candidate"] = identifier(json.loads(response)["sandboxID"])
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


def public_probe(sandbox, path, token="own"):
    headers = dict(sandbox.connection_config.sandbox_headers)
    if token is None:
        headers.pop("X-Access-Token", None)
    elif token != "own":
        headers["X-Access-Token"] = token
    if path is None:
        # One harmless Connect server-stream request. Never replay it.
        payload = b'{"process":{"cmd":"/bin/true"}}'
        headers.update({"Content-Type": "application/connect+json", "Connect-Protocol-Version": "1"})
        return http("POST", sandbox.envd_api_url.rstrip("/") + "/process.Process/Start", headers,
                    b"\x00" + len(payload).to_bytes(4, "big") + payload)
    return http("GET", sandbox.envd_api_url.rstrip("/") + "/files?" + urlencode({"path": path}), headers)


def wait_until_expiry(native, ident, uid, detail, *, sandbox=None, path=None):
    case = "expiry" if sandbox is not None else "lost"
    window = None
    detail["live_samples"] = 0
    while True:
        sample = time.monotonic()
        window = native.expiry_deadline(ident, case, detail, window)
        require(native.cr_uid(ident) == uid, "pre-expiry CR changed")
        if sandbox is not None:
            code, data = public_probe(sandbox, path)
            require((code, data) == (200, b"live"), "premature file denial")
            code, data = public_probe(sandbox, None)
            require(code == 200 and b'"end"' in data and b'"error"' not in data, "premature command denial")
        now = time.monotonic()
        require(now - sample <= 1 and now < window.earliest, "late live observation")
        detail["live_samples"] += 1
        detail["last_live_before_s"] = round(window.earliest - now, 3)
        if window.earliest - now <= 1:
            break
        # Vary the phase within the one-second Date bucket to refine the intersection.
        time.sleep(min(.875, window.earliest - now - .75))

    require(detail["live_samples"] >= 2, "insufficient pre-expiry observations")
    require(window.uncertainty <= .25 and window.nominal - window.latest >= -1.25 and
            window.nominal - window.earliest <= 1.25, "native clock uncertainty")
    # Continue observing through the uncertainty interval. A terminal sample
    # inside it cannot prove expiration. The first post-expiry request starts
    # at or after the latest bound, while all budgets start at the earliest.
    while True:
        left = window.latest - time.monotonic()
        if left <= 0:
            break
        time.sleep(min(.05, left))
        if time.monotonic() < window.latest:
            code, item = native.call("GET", "/sandboxes/" + identifier(ident))
            require(code == 200 and item["status"]["state"] == "Running", "terminal before latest expiry")
            require(native.own(item, case) == ident, "expiry ownership")
            end = datetime.fromisoformat(item["expiresAt"].replace("Z", "+00:00"))
            require(end.isoformat() == detail["expires_at"], "native expiration changed")
    require(time.monotonic() - window.latest <= .25, "missed expiry observation window")
    return window


def denial_class(status, body):
    require(status in {404, 502, 503}, "old public route not revoked")
    message = json.loads(body)
    require(message["code"] == status, "denial status mismatch")
    kind = {(404, "Not Found"): "confirmed_missing",
            (502, "The sandbox was not found"): "confirmed_missing",
            (503, "The sandbox is not ready"): "not_ready",
            (503, "Service Unavailable"): "state_unconfirmed",
            (503, "The sandbox state could not be confirmed"): "state_unconfirmed"}.get((status, message["message"]))
    require(kind is not None, "unconfirmed route denial")
    return kind


def route_absent(sandbox, path, trigger=None, detail=None, expiry=False, uncertainty=0):
    started = time.monotonic()
    if trigger is None:
        trigger = started
    detail = {} if detail is None else detail
    observations = detail["observations"] = []
    budget_start = trigger - uncertainty if expiry else started
    while True:
        row = {}
        observations.append(row)
        code, body = public_probe(sandbox, path)
        row.update(http=code, after_trigger_s=round(time.monotonic() - trigger, 3))
        row["file_class"] = denial_class(code, body)
        command, body = public_probe(sandbox, None)
        row.update(command_http=command, command_after_trigger_s=round(time.monotonic() - trigger, 3))
        row["command_class"] = denial_class(command, body)
        now = time.monotonic()
        require(now - budget_start <= 5, "route observation deadline")
        if row["file_class"] == row["command_class"] == "confirmed_missing":
            detail.update(final_http=code, command_http=command, confirmed_missing_s=round(now - trigger, 3))
            return detail
        require(now - budget_start < 5, "route observation deadline")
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
                self.details["stream_error_type"] = type(exc).__name__
            finally:
                self.finished_at = time.monotonic()
                self.finished.set()

        self.thread = Thread(target=run, daemon=True)
        self.started = time.monotonic()
        self.thread.start()
        require(self.ready.wait(10) and not self.finished.is_set(), "live SDK stream control required")

    def closed(self, trigger=None, *, uncertainty=0, detail=None):
        started = time.monotonic()
        self.thread.join(timeout=10)
        detail = {} if detail is None else detail
        finished = self.finished.is_set()
        detail.update(observed_close_wait_s=round(time.monotonic() - started, 3),
                      stream_finished=finished,
                      stream_lifetime_s=round(self.finished_at - self.started, 3) if finished else None,
                      close_after_trigger_s=round(self.finished_at - (self.started if trigger is None else trigger), 3)
                      if finished else None,
                      expiry_uncertainty_s=round(uncertainty, 3), **(self.details if finished else {}))
        require(finished and detail.get("stream_error_type") != "TimeoutException" and
                self.finished_at - self.started < 140, "stream close not proven before its own timeout")
        require(trigger is None or 0 <= self.finished_at - trigger <= 10 - uncertainty, "stream outside trigger window")
        return detail


def functional(spec, results, pair, native, Sandbox, *, cleanup_alarm=False):
    prefix = spec.get("compat_prefix", "/compat/e2b").rstrip("/")
    api = pair.urls["adapter"] + prefix
    tls = spec.get("tls")
    options = dict(template="base", api_url=tls["api_url"] if tls else api,
                   sandbox_url=tls["sandbox_url"] if tls else pair.urls["router"],
                   api_key=pair.env["E10_ADAPTER_KEY"], retries=0, http_version="1.1", request_timeout=60)
    attempted, candidates = [], set()
    home = "/root" if spec["default_user"] == "root" else "/home/" + spec["default_user"]

    def create(case, ttl=None, *, returned=None, **overrides):
        attempted.append(case)
        kwargs = dict(options, **overrides, metadata=native.metadata(case))
        if ttl is not None:  # Omitted means absent from SDK kwargs, including for default tests.
            kwargs["timeout"] = ttl
        sandbox = Sandbox.create(**kwargs)
        if returned is not None:
            returned.update(wall=time.time(), monotonic=time.monotonic())
        candidates.add(identifier(sandbox.sandbox_id))
        return sandbox

    def raw(case, body, expected, path="/v2/sandboxes", headers=None, detail=None):
        attempted.append(case)
        payload = {"templateID": "base", "metadata": native.metadata(case), **body}
        auth = {} if case.startswith("credential-") else {"X-API-KEY": pair.env["E10_ADAPTER_KEY"]}
        code, response = http("POST", api + path, {**auth, "Content-Type": "application/json", **(headers or {})},
                              json.dumps(payload).encode(), 60)
        if detail is not None:
            detail["http"] = code
        payload = json.loads(response) if response else None
        if isinstance(payload, dict) and "sandboxID" in payload:
            candidates.add(identifier(payload["sandboxID"]))
        require(code == expected, "raw create status")
        return payload

    def interval(ident, case, expected, returned=None):
        uid = native.running(ident, case)
        path = "/sandboxes/" + identifier(ident)
        if returned is None:
            code, item = native.call("GET", path)
        else:
            dates = []
            mono_sent, sent = time.monotonic(), time.time()
            code, item = native.call("GET", path, dates=dates)
            received, mono_received = time.time(), time.monotonic()
        require(code == 200, "native interval observation")
        seconds = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        actual = seconds(item["expiresAt"]) - seconds(item["createdAt"])
        require(abs(actual - expected) <= 1, "unclamped native interval")
        detail = {"sandbox_id": ident, "cr_uid": uid, "native_interval_s": actual}
        if returned is not None:
            detail.update(remaining_at_create_return(item["expiresAt"], returned, dates,
                                                    sent, received, mono_sent, mono_received))
        return detail

    def reject(case, body, **kwargs):
        with results.case(case) as detail:
            raw(case, body, 400, **kwargs)
            records = native.discover(case)
            detail.update(http=400, observed_allocations=len(records), scope="raw")
            require(not records, "rejected request allocated")

    def release(ident, uid, node, trigger):
        first_observation = time.monotonic() - trigger
        while True:
            if native.absent(ident) and native.runtime_paths_absent(node, uid) and native.vmm_absent(node, uid):
                elapsed = time.monotonic() - trigger
                require(elapsed <= 60, "late resource release")
                return {"first_observation_after_trigger_s": round(first_observation, 3),
                        "confirmed_release_after_trigger_s": round(elapsed, 3), "cr_uid": uid,
                        "runtime_uid_paths_absent": True, "vmm_absent": True}
            require(time.monotonic() - trigger < 60, "resource release observation budget")
            time.sleep(.5)

    try:
        # A raw create can populate the template cache. Sample the SDK first,
        # even on a run where its create fails or the response is lost.
        with results.case("first-sdk-loop") as detail:
            request_budget = 190 if spec["cache_state"] == "cold" else 60
            returned = {}
            detail.update(step="create", cache_state=spec["cache_state"], transport="tls" if tls else "loopback-http",
                          sdk_request_timeout_s=request_budget, requested_lifetime_s=300,
                          remaining_lifetime_at_create_return_lower_s=None,
                          remaining_lifetime_at_create_return_upper_s=None,
                          remaining_lifetime_estimate_reason="create_not_returned")
            started = time.monotonic()
            try:
                first = create("first", 300, returned=returned, request_timeout=request_budget)
            except Exception as exc:
                status = getattr(exc, "status_code", None)
                if type(status) is int and 100 <= status <= 599:
                    detail["http"] = status
                raise
            finally:
                if returned:
                    detail.update(create_returned_wall_s=returned["wall"], create_returned_monotonic_s=returned["monotonic"],
                                  remaining_lifetime_estimate_reason="post_command_native_observation_not_reached")
                finished = returned["monotonic"] if returned else time.monotonic()
                detail["create_elapsed_s"] = round(finished - started, 3)

            # An intervening readiness probe can mask a first-command race.
            detail["step"] = "command"
            command = first.commands.run("printf 'e10-first\\n' && id -un")
            expected = "e10-first\n" + spec["default_user"] + "\n"
            require((command.stdout, command.stderr, command.exit_code) == (expected, "", 0), "first command result")
            detail.update(stdout=expected, stderr="", exit_code=0, step="native")
            ident = first.sandbox_id
            detail["remaining_lifetime_estimate_reason"] = "native_observation_unavailable"
            detail.update(interval(ident, "first", 300, returned))
            uid = detail["cr_uid"]
            node = native.locate_runtime(uid)
            require(not native.vmm_absent(node, uid), "running VMM positive control")
            detail.update(runtime_node=node, step="directory")
            directory = home + "/" + native.run
            command = first.commands.run("umask 077 && mkdir '" + directory + "' && stat -c '%a %U' '" + directory + "'")
            require(command.exit_code == 0 and not command.stderr and command.stdout.strip() == "700 " + spec["default_user"],
                    "private directory required")
            detail.update(directory_mode="0700", owner=spec["default_user"], step="write")
            path = directory + "/roundtrip.txt"
            payload = "e10-first " + native.run + "\n"
            first.files.write(path, payload)
            detail["step"] = "read"
            require(first.files.read(path) == payload, "first file roundtrip")
            detail.update(bytes=len(payload.encode()), step="kill")
            trigger = time.monotonic()
            require(first.kill() is True, "first SDK kill acceptance")
            detail.update(kill_accepted=True, step="release")
            detail.update(release(ident, uid, node, trigger))
            detail.update(native_absent=True, cr_absent=True)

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
                headers = {} if auth == "missing" else {"X-API-KEY": "e10-invalid"}
                raw(case, {}, 401, headers=headers)
                require(not native.discover(case), "credential rejection without allocation")
                detail["http"] = 401
        for label, body, ttl in (("raw-default", {}, 300), ("raw-sixty", {"timeout": 60}, 60)):
            with results.case(label) as detail:
                started = time.monotonic()
                response = raw(label, body, 201, detail=detail)
                ident = identifier(response["sandboxID"])
                detail.update(interval(ident, label, ttl))
                detail.update(create_elapsed_s=round(time.monotonic() - started, 3), cache_state="unclassified")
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
                    detail.update(sdk_error_type=type(exc).__name__, scope="sdk")
                else:
                    raise CheckFailed("SDK invalid TTL accepted")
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
            for key, headers in (("anonymous", {}), ("authenticated", {"X-API-KEY": pair.env["E10_ADAPTER_KEY"]})):
                codes = [http("GET", pair.urls["adapter"] + p, headers)[0] for p in ("/sandboxes", "/v2/sandboxes")]
                detail[key] = codes
                require(set(codes) <= ({401, 404} if not headers else {404}), "unexpected root E2B route")

        # SDK command/file checks are separate; only trusted TLS executions enter T3.
        with results.case("adapter-restart") as restart:
            a = create("restart", 300)
            before = native.running(a.sandbox_id, "restart")
            restart.update(sandbox_id=a.sandbox_id, cr_uid=before, process_mode=spec.get("process_mode", "separate"))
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
                        raise CheckFailed("nonzero exit not reported")
                with results.case("command-timeout"):
                    try:
                        a.commands.run("sleep 5", timeout=1)
                    except TimeoutException:
                        pass
                    else:
                        raise CheckFailed("command timeout not reported")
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
                        raise CheckFailed("missing path accepted")
            restart_path = home + "/" + native.run + "-restart"
            a.files.write(restart_path, "same-instance")
            pair.restart_adapter()
            code, _ = public_probe(a, restart_path)
            native_code, item = native.call("GET", "/sandboxes/" + identifier(a.sandbox_id))
            restart.update(http=code, native_http=native_code,
                           native_state=item["status"]["state"] if item else "Absent",
                           same_cr_uid=native.cr_uid(a.sandbox_id) == before)
            require(a.files.read(restart_path) == "same-instance" and code == 200 and
                    native.running(a.sandbox_id, "restart") == before, "post-restart existing instance")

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
        if results.data["cases"]["two-instances"]["result"] == "PASS":
            with results.case("public-token-denials") as detail:
                statuses = detail["statuses"] = []
                for index, (sandbox, uid, path, payload) in enumerate(allocations):
                    require(public_probe(sandbox, path) == (200, payload.encode()), "valid token control")
                    other = allocations[1-index][0].connection_config.sandbox_headers["X-Access-Token"]
                    status, output = public_probe(sandbox, None)
                    require(status == 200 and b'"end"' in output and b'"error"' not in output, "command route control")
                    for token in (None, "e10-invalid", other):
                        statuses.extend(public_probe(sandbox, target, token)[0] for target in (path, None))
                    require(public_probe(sandbox, path) == (200, payload.encode()), "valid token post-control")
                require(statuses == [401] * 12, "explicit token rejection")

        # Each lifecycle scenario allocates its own instance, even after earlier failures.
        for mode in ("sdk-delete", "native-delete", "expiry"):
            stream, window = None, None
            with results.case(mode) as detail:
                sandbox = create(mode, 60 if mode == "expiry" else 120)
                uid = native.running(sandbox.sandbox_id, mode)
                node = native.locate_runtime(uid)
                require(not native.vmm_absent(node, uid), "running VMM positive control")
                path = home + "/" + native.run + "-" + mode
                sandbox.files.write(path, "live")
                require(public_probe(sandbox, path) == (200, b"live"), "existing public file control")
                with results.case(mode + "-stream-control"):
                    stream = Stream(sandbox)
                detail.update(sandbox_id=sandbox.sandbox_id, cr_uid=uid)
                trigger = time.monotonic()
                if mode == "sdk-delete":
                    accepted = sandbox.kill()
                    returned_at = time.monotonic()
                    closed_at_return = bool(stream and stream.finished.is_set() and trigger <= stream.finished_at <= returned_at
                                            and stream.details.get("stream_error_type") != "TimeoutException")
                    detail.update(returned=accepted, response_s=round(returned_at - trigger, 3))
                    require(accepted is True, "kill acceptance")
                    with results.case("sdk-delete-synchronous-close") as synchronous:
                        synchronous["finished_at_response"] = closed_at_return
                        require(closed_at_return, "stream must finish before kill returns")
                elif mode == "native-delete":
                    native.delete(sandbox.sandbox_id)
                    detail["response_s"] = round(time.monotonic() - trigger, 3)
                else:
                    window = wait_until_expiry(native, sandbox.sandbox_id, uid, detail, sandbox=sandbox, path=path)
                    trigger = window.latest
                with results.case(mode + "-route") as route:
                    route_absent(sandbox, path, trigger, route, expiry=window is not None,
                                 uncertainty=window.uncertainty if window else 0)
                if window:
                    detail.update(native.wait_expired(sandbox.sandbox_id, uid, node, window))
            passed = results.data["cases"][mode]["result"] == "PASS"
            # The stream thread records its own finish time even when a release observation fails.
            if stream is not None and (passed or window is not None):
                with results.case(mode + "-stream-close") as detail:
                    stream.closed(trigger, uncertainty=window.uncertainty if window else 0, detail=detail)
            if not passed:
                continue
            if mode != "expiry":
                with results.case(mode + "-release") as detail:
                    detail.update(release(sandbox.sandbox_id, uid, node, trigger))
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
                    raise CheckFailed("lost response unexpectedly succeeded")
            if "candidate" in state:
                candidates.add(state["candidate"])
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
                window = wait_until_expiry(native, orphan, uid, detail)
                detail.update(native.wait_expired(orphan, uid, node, window, "lost"))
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
            unclaimed = sorted(candidates - set(cleaned))
            detail.update(confirmed_absent_ids=cleaned, unclaimed_candidate_ids=unclaimed, error_types=errors)
            require(not errors and not unclaimed, "operator cleanup incomplete")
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
    phase = "preflight"

    def deadline(signum, frame):
        raise RunInterrupted("run deadline or termination")

    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGTERM, deadline)
    signal.signal(signal.SIGINT, deadline)
    signal.alarm(900)
    try:
        with results.case("preflight"):
            spec = load_json(args.spec, results=results)
            preflight(spec, results)
        if results.data["cases"]["preflight"]["result"] != "PASS":
            return 1
        with results.case("static-audit-inputs") as detail:
            files = spec["audit_files"]
            require(all(Path(path).is_file() for path in files), "audit input required")
            detail.update(files=[dict(index=i, sha256=digest(path, nonempty="audit file")) for i, path in enumerate(files)],
                          assessment="content_requires_operator_review")
        if results.data["cases"]["static-audit-inputs"]["result"] != "PASS":
            return 1
        os.environ["E2B_CONNECTION_RETRIES"] = "0"
        os.environ["NO_PROXY"] = os.environ["no_proxy"] = "*"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            os.environ.pop(name, None)
        # Import only after explicit opt-in and preflight; never monkeypatch SDK.
        phase = "sdk-import"
        results.data["sdk_identity"] = sdk_identity(spec)
        from e2b import Sandbox
        phase = "shim-setup"
        with tempfile.TemporaryDirectory(prefix="e10-shim-") as temp:
            pair = Pair(spec, results.data["run"], Path(temp))
            results.data["listeners"] = pair.starts
            try:
                pair.start("adapter")
                pair.start("router")
                native = Native(spec, results.data["run"])
                phase = "functional"
                functional(spec, results, pair, native, Sandbox, cleanup_alarm=True)
            finally:
                try:
                    pair.close()
                except Exception:
                    phase = "shim-stop"
                    raise
    except Exception as exc:
        failure = {"phase": phase, "error_type": type(exc).__name__}
        if isinstance(exc, CheckFailed):
            failure["reason"] = str(exc)
        results.data["runner_failure"] = failure
        results.data.setdefault("first_failure", failure)
    finally:
        signal.alarm(0)
        results.save()
        if "runner_failure" in results.data:
            print(results.data["runner_failure"]["phase"] + ": FAIL", flush=True)
        for name, detail in results.data["cases"].items():
            print(name + ": " + detail["result"], flush=True)
    return {"PASS": 0, "FAIL": 1, "NOT_RUN": 2}[results.data["result"]]


if __name__ == "__main__":
    raise SystemExit(main())
