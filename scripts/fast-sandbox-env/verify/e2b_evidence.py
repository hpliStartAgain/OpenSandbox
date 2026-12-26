# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Input checks and private evidence for the opt-in E2B Gate 1a runner."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from importlib.metadata import distribution, distributions, version
from importlib.util import find_spec
import json
import os
from pathlib import Path
import platform
import re
import secrets
import ssl
import stat
import sys
import tempfile
import time
from urllib.parse import urlsplit

SDK_VERSION = "2.62.1"
SDK_WHEEL_SHA256 = "67f43430ae8ba323e3196a46a53a332dec08172ecd2c12d6dd4b64700dfc77df"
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


class CheckFailed(AssertionError):
    """Only fixed, local diagnostic text is safe for the report."""


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


class RunInterrupted(TimeoutError):
    pass


def digest(path, *, nonempty=None):
    try:
        with Path(path).open("rb") as stream:
            result = hashlib.sha256()
            for block in iter(lambda: stream.read(65536), b""):
                result.update(block)
            if nonempty:
                require(stream.tell() > 0, f"empty {nonempty}")
            return result.hexdigest()
    except RunInterrupted:
        raise
    except (OSError, ValueError):
        raise CheckFailed(f"cannot read {nonempty or 'input file'}") from None


def fields(obj, label, required, *, optional=None, closed=False):
    """Only schema literals may enter diagnostics, never producer-provided keys or values."""
    require(isinstance(obj, dict), f"invalid {label} object")
    for key, kind in required.items():
        require(key in obj, f"missing {label} field {key}")
        kinds = kind if isinstance(kind, tuple) else (kind,)
        require(type(obj[key]) in kinds, f"invalid {label} field {key}")
    for key, kind in (optional or {}).items():
        require(key not in obj or type(obj[key]) is kind, f"invalid {label} field {key}")
    if closed:
        require(set(obj) <= required.keys() | (optional or {}).keys(), f"unknown {label} field")


def read_json(path, label):
    """Parse and fingerprint a single bounded snapshot, including its original whitespace."""
    def unique(pairs):
        data = dict(pairs)
        require(len(data) == len(pairs), f"duplicate {label} field")
        return data

    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(LIMIT + 1)
        require(len(raw) <= LIMIT, f"{label} size limit")
        value = json.loads(raw, object_pairs_hook=unique)
    except RunInterrupted:
        raise
    except OSError:
        raise CheckFailed(f"cannot read {label}") from None
    except (ValueError, RecursionError):
        raise CheckFailed(f"invalid {label} JSON") from None
    return value, hashlib.sha256(raw).hexdigest()


def load_json(path, *, results=None):
    spec, checksum = read_json(path, "run spec")
    if results is not None:
        results.data["spec_sha256"] = checksum
    return spec


def parse_url(raw):
    # urlsplit silently strips some control characters before parsing.
    require(isinstance(raw, str) and raw and not re.search(r"[\s\x00-\x1f\x7f]", raw), "invalid URL")
    require("?" not in raw and "#" not in raw, "plain URL required")
    try:
        parsed = urlsplit(raw)
        # Accessing port also validates its syntax and range.
        _ = parsed.port
        require(parsed.username is None and not parsed.netloc.endswith(":"), "plain URL required")
    except ValueError:
        raise CheckFailed("invalid URL") from None
    return parsed


def loopback_url(raw):
    parsed = parse_url(raw)
    require(parsed.scheme in {"http", "https"} and parsed.hostname == "127.0.0.1", "loopback URL required")
    require(parsed.path in {"/v1", "/v1/"} and parsed.port, "native /v1 URL required")
    return raw.rstrip("/")


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value), "resource ID")
    return value


def snapshot_details(details):
    """Detach nested producer data and reject lossy or unbounded JSON conversions."""
    remaining = LIMIT

    def snapshot(value, depth=0):
        nonlocal remaining
        require(depth <= 16, "invalid case details")
        # Charge each occurrence, even when multiple fields share the same object.
        remaining -= 2
        require(remaining >= 0, "invalid case details")
        if type(value) is dict:
            require(all(type(key) is str for key in value), "invalid case details")
            return {snapshot(key, depth + 1): snapshot(item, depth + 1) for key, item in value.items()}
        if type(value) is list:
            return [snapshot(item, depth + 1) for item in value]
        require(value is None or type(value) in (str, int, bool, float), "invalid case details")
        if type(value) is str:
            require(len(value) <= remaining, "invalid case details")
        remaining -= len(json.dumps(value, allow_nan=False))
        require(remaining >= 0, "invalid case details")
        return value

    try:
        return snapshot(details)
    except ValueError:
        raise CheckFailed("invalid case details") from None


class Results:
    STATUSES = ("PASS", "FAIL", "NOT_RUN")
    RESERVED = {"result", "error_type", "reason", "elapsed_s", "later_attempts"}

    def __init__(self, output):
        self.output = output
        self._interruption = None
        # Reserve a quarter of the CI input limit for the 95 verdicts, receipts and run metadata.
        self.details_left = LIMIT * 3 // 4
        self.data = {"schema": "osep0027-e10a-v2", "run": "e10-" + secrets.token_hex(12),
                     "started_at": datetime.now(timezone.utc).isoformat(),
                     "sdk": SDK_VERSION, "http_version": "1.1", "request_retries": 0,
                     "connection_retries": 0,
                     # The five core cases count toward the verdict, outside the 90 grouped leaves.
                     "denominator": PLAN, "core_cases": CORE, "total_cases": len(CASES),
                     "claim": "observations_require_independent_review",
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
            if name == "tls-sdk":
                # The runner hashes the SDK's configured CA again after its HTTPS command.
                expected = self.data.get("tls_ca_sha256")
                require(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected)
                        and details.get("ca_sha256") == expected, "TLS CA differs from preflight")
        except BaseException as exc:
            # SDK, urllib and subprocess exceptions can embed credentials/URLs.
            outcome = {"result": "FAIL", "error_type": type(exc).__name__}
            if isinstance(exc, CheckFailed):
                outcome["reason"] = str(exc)
            self.data.setdefault("first_failure", {"case": name, "error_type": type(exc).__name__})
            if isinstance(exc, RunInterrupted) or not isinstance(exc, Exception):
                # Cleanup and runner finalization can save again while unwinding.
                if self._interruption is None:
                    self._interruption = {"case": name, "error_type": type(exc).__name__}
                raise
        else:
            outcome = {"result": "PASS"}
        finally:
            # Only the recorder owns the verdict, diagnostics, duration and retry history.
            outcome["elapsed_s"] = round(time.monotonic() - started, 3)
            try:
                observed = snapshot_details({k: v for k, v in details.items() if k not in self.RESERVED})
                if observed:
                    size = len(json.dumps(observed, allow_nan=False))
                    require(size <= self.details_left, "case details exceed report budget")
                    self.details_left -= size
                    outcome.update(observed)
            except CheckFailed as error:
                # CI needs the original hot/cold observation even when other details are discarded.
                cache = details.get("cache_state")
                if name == "first-sdk-loop" and type(cache) is str and cache in ("cold", "hot"):
                    outcome["cache_state"] = cache
                # Invalid observations cannot turn a failure or interrupt into a different fault.
                if outcome["result"] == "PASS":
                    outcome.update(result="FAIL", error_type="CheckFailed", reason=str(error))
                    self.data.setdefault("first_failure", {"case": name, "error_type": "CheckFailed"})
            previous = self.data["cases"][name]
            if previous["result"] == "FAIL":
                previous.setdefault("later_attempts", []).append(outcome)
            else:
                self.data["cases"][name] = outcome
            self.save()

    def _interrupted_report(self):
        """Preserve verdicts on overflow without mutating the live cleanup record."""
        # Keep the original, budgeted case details. Retry history, external event
        # arrays and the installed package inventory can exceed the remaining space.
        keys = ("schema", "run", "started_at", "sdk", "http_version", "request_retries", "connection_retries",
                "denominator", "core_cases", "total_cases", "claim", "result", "counts", "coverage",
                "first_failure", "runner_failure", "first_create_cache_state", "process_mode", "versions",
                "timeout_policy", "tls_ca_sha256", "measured_shim_sha256", "spec_sha256")
        report = {key: self.data[key] for key in keys if key in self.data}
        report["report_truncated"] = dict(self._interruption, reason="evidence report size limit")
        report["cases"] = {name: {k: v for k, v in row.items() if k != "later_attempts"}
                           for name, row in self.data["cases"].items()}
        if "sdk_identity" in self.data:
            report["sdk_identity"] = {k: v for k, v in self.data["sdk_identity"].items()
                                      if k in ("source_sha256", "record_sha256", "dependencies")}
        return report

    def save(self):
        cases = self.data["cases"]
        require(isinstance(cases, dict) and cases.keys() == set(CASES), "invalid case set")
        require(all(isinstance(row, dict) and row.get("result") in self.STATUSES for row in cases.values()),
                "invalid case status")
        require(all(cases[name]["result"] == "NOT_RUN" for name in EXCLUDED), "prohibited case status")
        statuses = [row["result"] for row in cases.values()]
        result = "FAIL" if "FAIL" in statuses else "NOT_RUN" if "NOT_RUN" in statuses else "PASS"
        self.data["result"] = "FAIL" if "runner_failure" in self.data else result
        self.data["counts"] = {status: statuses.count(status) for status in self.STATUSES}
        for group, names in PLAN.items():
            self.data.setdefault("coverage", {})[group] = {
                status: sum(self.data["cases"][name]["result"] == status for name in names)
                for status in self.STATUSES}
        # Measure the exact wire bytes before touching the last complete report.
        payload = (json.dumps(self.data, allow_nan=False) + "\n").encode("ascii")
        if len(payload) > LIMIT and self._interruption is not None:
            payload = (json.dumps(self._interrupted_report(), allow_nan=False) + "\n").encode("ascii")
        require(len(payload) <= LIMIT, "evidence report size limit")
        temp = self.output / "results.tmp"
        temp.write_bytes(payload)
        temp.replace(self.output / "results.json")


def package_name(name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name), "package name")
    return re.sub(r"[-_.]+", "-", name).lower()


def require_linux_amd64():
    require(sys.platform == "linux" and platform.machine() in {"x86_64", "amd64"}, "Linux/amd64 required")


def dependencies(spec, installed):
    """Compare a reviewed wheel lock with pip's offline installation report and this environment."""
    if not {"wheelhouse_manifest", "install_receipt"}.intersection(spec):
        return {"assessment": "operator_supplied_unverified"}

    require_linux_amd64()
    for key in ("wheelhouse_manifest", "install_receipt"):
        require(isinstance(spec.get(key), str) and Path(spec[key]).is_absolute(), "both dependency receipts required")
    manifest, manifest_hash = read_json(spec["wheelhouse_manifest"], "wheel manifest")
    report, report_hash = read_json(spec["install_receipt"], "install receipt")
    fields(manifest, "wheel manifest", {"python": str, "platform": str, "sdk": str, "wheels": list})
    fields(report, "install receipt", {"environment": dict, "version": str, "pip_version": str, "install": list})
    env = report["environment"]
    fields(env, "install environment", {"sys_platform": str, "platform_machine": str, "python_full_version": str})
    require(manifest["sdk"] == SDK_VERSION and manifest["platform"] == "linux-x86_64"
            and env["sys_platform"] == "linux" and env["platform_machine"] == "x86_64"
            and manifest["python"] == env["python_full_version"] == platform.python_version(), "dependency runtime")
    require(report["version"] == "1" and report["pip_version"] == installed.get("pip"), "pip report version")
    locked = {}
    for entry in manifest["wheels"]:
        fields(entry, "wheel", {"name": str, "filename": str, "version": str, "sha256": str})
        name, filename = package_name(entry["name"]), entry["filename"]
        require(name not in locked and name != "pip" and re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", filename)
                and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), "invalid or duplicate wheel")
        require(filename.count("-") >= 4, "wheel filename")
        dist, ver, *_ = filename.split("-")
        require(package_name(dist) == name and ver == entry["version"], "wheel identity")
        locked[name] = (ver, filename, entry["sha256"])
    require(locked.get("e2b") == (SDK_VERSION, f"e2b-{SDK_VERSION}-py3-none-any.whl", SDK_WHEEL_SHA256),
            "pinned SDK wheel required")
    reported = {}
    for item in report["install"]:
        fields(item, "install entry", {"metadata": dict, "download_info": dict})
        metadata, info = item["metadata"], item["download_info"]
        fields(metadata, "install metadata", {"name": str, "version": str})
        fields(info, "download_info", {"url": str, "archive_info": dict})
        fields(info["archive_info"], "archive_info", {"hashes": dict})
        fields(info["archive_info"]["hashes"], "archive hashes", {"sha256": str})
        name = package_name(metadata["name"])
        url = parse_url(info["url"])
        require(name not in reported and url.scheme == "file" and not url.netloc, "duplicate or nonlocal wheel")
        reported[name] = (metadata["version"], Path(url.path).name, info["archive_info"]["hashes"]["sha256"])
    require(reported == locked, "pip report differs from wheel lock")
    require({name: row[0] for name, row in locked.items()} ==
            {name: ver for name, ver in installed.items() if name != "pip"}, "installed set differs from wheel lock")
    return dict(assessment="matched_operator_receipts", manifest_sha256=manifest_hash, install_sha256=report_hash,
                pip_version=report["pip_version"], wheel_count=len(locked))


def sdk_identity(spec):
    dist = distribution("e2b")
    root = Path(dist.locate_file("e2b")).resolve()
    origin = Path(find_spec("e2b").origin).resolve()
    require(origin == root / "__init__.py", "shadowed SDK")
    # Canonical paths and SHA-256 values from the pinned wheel, excluding generated bytecode.
    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    tree = "".join(p.relative_to(root.parent).as_posix() + "\0" + digest(p) for p in files)
    source = hashlib.sha256(tree.encode()).hexdigest()
    require(source == "ad0b825443a20608a69c5d4e22b6c0a076c8806996151d65d3cb39b17acef916", "SDK source mismatch")
    record = next(p.locate() for p in dist.files if p.name == "RECORD" and p.parent.name.endswith(".dist-info"))
    installed = {}
    for package in distributions():
        name = package_name(package.name)
        require(name not in installed, "duplicate installed distribution")
        installed[name] = package.version
    require(installed.get("e2b") == SDK_VERSION, "unexpected SDK version")
    return dict(python=sys.executable, module=str(origin), source_sha256=source, record=str(record),
                record_sha256=digest(record), installed=installed, dependencies=dependencies(spec, installed))


REQUIRED_SPEC = {
    "native_url": str, "native_template_id": str, "shim_binary": str, "shim_sha256": str,
    "timeout_max_seconds": int, "native_timeout_receipt": str, "default_user": str, "context": str,
    "namespace": str, "runtime_nodes": list, "cache_state": str, "cache_receipt": str,
    "version_receipt": str, "audit_files": list, "versions": dict,
}
OPTIONAL_SPEC = {
    "process_mode": str, "compat_prefix": str, "listen_ports": dict, "tls": dict,
    "external_receipts": dict, "wheelhouse_manifest": str, "install_receipt": str,
}
EVENTS = {
    "native-create-response-loss": ("forwarded-create", "response-dropped", "runtime-released"),
    "native-delete-response-loss": ("forwarded-delete", "response-dropped", "runtime-released"),
    "observer-failure": ("observer-unavailable", "route-rejected", "observer-recovered"),
}


def external_paths(inputs):
    require(isinstance(inputs, dict) and all(case in EVENTS and isinstance(path, str)
            and Path(path).is_absolute() for case, path in inputs.items()), "external case/path not authorized")


def pin_tls_ca(tls, output):
    """Use one bounded copy of the public bundle for preflight and later SDK calls."""
    snapshot = None
    try:
        directory = output.lstat()
        require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
                and directory.st_mode & 0o777 == 0o700, "private TLS output directory required")
        with Path(tls["ca_file"]).open("rb") as source:
            raw = source.read(LIMIT + 1)
        require(0 < len(raw) <= LIMIT and b"PRIVATE KEY-----" not in raw, "invalid TLS ca_file")
        checksum = hashlib.sha256(raw).hexdigest()
        with tempfile.NamedTemporaryFile(dir=output, prefix="ca-", suffix=".pem", delete=False) as bundle:
            snapshot = Path(bundle.name)
            bundle.write(raw)
        ssl.create_default_context(cafile=str(snapshot))
        require(digest(snapshot) == checksum, "invalid TLS ca_file")
        os.environ["SSL_CERT_FILE"] = str(snapshot)
        tls["ca_file"] = str(snapshot)
        snapshot = None
        return checksum
    except RunInterrupted:
        raise
    except (OSError, ValueError):
        raise CheckFailed("invalid TLS ca_file") from None
    finally:
        if snapshot is not None:
            snapshot.unlink(missing_ok=True)


def preflight(spec, results):
    fields(spec, "run spec", REQUIRED_SPEC, optional=OPTIONAL_SPEC, closed=True)
    require(1 <= len(spec["audit_files"]) <= 10 and all(isinstance(path, str) and Path(path).is_absolute()
            for path in spec["audit_files"]), "invalid audit_files")
    external_paths(spec.get("external_receipts", {}))
    require_linux_amd64()
    require(os.access("/dev/kvm", os.R_OK | os.W_OK), "accessible KVM required")
    require(version("e2b") == SDK_VERSION, "pinned SDK required")
    require(os.environ.get("E10_NATIVE_API_KEY"), "native credential required")
    spec["native_url"] = loopback_url(spec["native_url"])
    require(spec.get("compat_prefix", "/compat/e2b") in {"/compat/e2b", "/compat/e2b/"}, "fixed scoped prefix")
    require(spec.get("process_mode", "separate") in {"separate", "serve"}, "process mode")
    ports = spec.get("listen_ports", {})
    require(isinstance(ports, dict) and set(ports) <= {"adapter", "router"}, "listener map")
    require(all(type(port) is int and 1024 <= port <= 65535 for port in ports.values()) and
            len(set(ports.values())) == len(ports), "distinct unprivileged listener ports")
    if spec.get("process_mode") == "serve" or spec.get("tls"):
        require(set(ports) == {"adapter", "router"}, "fixed dual listeners required")
    tls = spec.get("tls")
    if "tls" in spec:
        fields(tls, "TLS", {"api_url": str, "sandbox_url": str, "ca_file": str}, closed=True)
        for key in ("api_url", "sandbox_url"):
            parsed = parse_url(tls[key])
            require(parsed.scheme == "https" and parsed.hostname and parsed.port != 0, "trusted HTTPS endpoint")
            path = "/compat/e2b" if key == "api_url" else ""
            require(parsed.path in {path, path + "/"}, "TLS endpoint path")
        require(Path(tls["ca_file"]).is_absolute(), "absolute public CA bundle")
    identifier(spec["native_template_id"])
    identifier(spec["namespace"])
    require(re.fullmatch(r"kind-[a-z0-9-]{1,60}", spec["context"]), "dedicated kind context required")
    require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", spec["default_user"]), "default user required")
    nodes = spec["runtime_nodes"]
    require(1 <= len(nodes) <= 8 and all(isinstance(node, str) for node in nodes)
            and len(set(nodes)) == len(nodes), "invalid runtime_nodes")
    for node in nodes:
        identifier(node)
    require(spec["cache_state"] in {"cold", "hot"}, "explicit cache state required")
    expected_cache = os.environ.get("E10_EXPECTED_CACHE_STATE")
    require(expected_cache is None or spec["cache_state"] == expected_cache, "CI cache state mismatch")
    binary = Path(spec["shim_binary"])
    require(binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK), "shim binary required")
    require(re.fullmatch(r"[0-9a-f]{64}", spec["shim_sha256"]) and
            digest(spec["shim_binary"]) == spec["shim_sha256"], "shim digest mismatch")
    versions = spec["versions"]
    version_fields = {"opensandbox_commit", "native_server_commit", "fast_sandbox_commit", "envd_commit",
              "envd_version", "envd_sha256", "template_digest", "host_kernel", "firecracker_version"}
    fields(versions, "versions", dict.fromkeys(sorted(version_fields), str), closed=True)
    for key, value in versions.items():
        pattern = r"[0-9a-f]{40}" if key.endswith("_commit") else r"[0-9a-f]{64}" if key.endswith(("_sha256", "_digest")) else r"[0-9A-Za-z._+ -]{1,100}"
        require(re.fullmatch(pattern, value) and value.lower() not in {"unknown", "unverified"},
                f"invalid version field {key}")
    require(versions["envd_version"] == "0.8.0" and
            versions["envd_commit"] == "f32ee8a2a50052f32e3632ceb451111a98dd5104", "pinned envd required")
    profile_max = spec["timeout_max_seconds"]
    require(type(profile_max) is int and 300 <= profile_max < 86400, "invalid shim profile timeout maximum")
    path = Path(spec["native_timeout_receipt"])
    require(path.is_absolute(), "absolute native timeout receipt required")
    receipt, checksum = read_json(path, "native timeout receipt")
    fields(receipt, "native timeout receipt", {"server_sha": str, "config_mount": str,
                                              "server.max_sandbox_timeout_seconds": dict})
    require(receipt["server_sha"] == versions["native_server_commit"] and Path(receipt["config_mount"]).is_absolute(),
            "native timeout receipt must identify server and mounted configuration")
    setting = receipt["server.max_sandbox_timeout_seconds"]
    fields(setting, "native timeout setting", {"present": bool, "value_seconds": (int, type(None))})
    present, maximum = setting["present"], setting["value_seconds"]
    require(type(present) is bool and (present and type(maximum) is int and maximum > 0 or
                                      not present and maximum is None), "invalid native timeout configuration")
    results.data["timeout_policy"] = {"profile_max_seconds": profile_max, "native_setting_present": present,
                                      "native_max_seconds": maximum, "receipt_sha256": checksum}
    require(maximum is None or maximum >= 300, "native limit incompatible with omitted 300-second default")
    require(maximum is None or profile_max <= maximum, "profile maximum exceeds native limit")
    evidence = {}
    for key in ("cache_receipt", "version_receipt"):
        path = Path(spec[key])
        require(path.is_absolute() and path.is_file(), f"invalid {key}")
        evidence[key + "_sha256"] = digest(path, nonempty=key)
    tls_ca_sha256 = pin_tls_ca(tls, results.output) if tls else None
    results.data.update(versions={"operator_supplied": versions, "evidence": evidence},
                        first_create_cache_state={"operator_supplied": spec["cache_state"], "case": "first-sdk-loop"},
                        native_template_id=spec["native_template_id"],
                        measured_shim_sha256=spec["shim_sha256"])
    results.data.update(process_mode=spec.get("process_mode", "separate"), tls_supplied=bool(tls),
                        tls_ca_sha256=tls_ca_sha256,
                        python_version=platform.python_version())


def validate_events(case, rows):
    require(3 <= len(rows) <= 100, "bounded observations")
    sequence = EVENTS[case]
    # The mutation is native POST /sandboxes (202) or DELETE /sandboxes/{id} (204).
    # A dropped response records the status actually accepted by the native server.
    creation = case == "native-create-response-loss"
    statuses = {
        "forwarded-create": {202}, "forwarded-delete": {204}, "response-dropped": {202 if creation else 204},
        "runtime-released": {200, 404}, "observer-unavailable": {503}, "route-rejected": {503},
        "observer-recovered": {200},
    }
    previous, identity, stage = 0, None, -1
    for row in rows:
        fields(row, "observation", {"event": str, "http": int, "id": str, "uid": str, "count": int,
                                    "elapsed_s": (int, float)}, closed=True)
        elapsed = row["elapsed_s"]
        require(previous <= elapsed <= 1800, "invalid observation elapsed_s")
        previous = elapsed
        event = row["event"]
        require(event in sequence, "event does not belong to case")
        index = sequence.index(event)
        if index == stage:
            require(event in {"observer-unavailable", "route-rejected", "observer-recovered", "runtime-released"},
                    "duplicate mutation or drop")
        else:
            require(index == stage + 1, "invalid event order")
            stage = index
        require(row["http"] in statuses[event], "invalid event status")
        # Each row records one mutation, one dropped response or one sampled read.
        # Additional reads have their own timestamps. A release counts the observation,
        # not the remaining resources.
        require(row["count"] == 1, "one event per observation required")
        require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", row["uid"]), "invalid observation UID")
        current = (identifier(row["id"]), row["uid"])
        if identity is None:
            identity = current
        require(current == identity, "observation identity changed")
    require(stage == len(sequence) - 1, "missing terminal event")


def external_receipts(spec, results):
    """Check correlation without turning external observations into a product verdict."""
    inputs = spec.get("external_receipts")
    external_paths(inputs)
    require(inputs, "external receipts required")
    deadline = time.monotonic() + 30
    while not all(Path(path).is_file() for path in inputs.values()):
        require(time.monotonic() < deadline, "external receipt publication deadline")
        time.sleep(0.25)
    evidence = {}
    for case, path in inputs.items():
        receipt, checksum = read_json(path, "external receipt")
        fields(receipt, "external receipt", {"schema": str, "case": str, "run": str, "shim_sha256": str,
                                             "process_mode": str, "observations": list}, closed=True)
        require(receipt["schema"] == "e10a-external-v1", "external receipt schema")
        require(receipt["case"] == case and receipt["run"] == results.data["run"] and
                receipt["shim_sha256"] == spec.get("shim_sha256") and
                receipt["process_mode"] == spec.get("process_mode", "separate"), "external receipt identity")
        validate_events(case, receipt["observations"])
        evidence[case] = {"sha256": checksum, "events": receipt["observations"],
                          "assessment": "structure_only_independent_review_required"}
    results.data["external_evidence"] = evidence
    results.save()
