#!/usr/bin/env python3
"""Prepare the manual E10 SDK environment, or export a content-free summary."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "e2b-gate1a-wheels.json"
LOCK = HERE / "e2b-gate1a-requirements.lock"
STATUSES = ("PASS", "FAIL", "NOT_RUN")

# Frozen E10a-v2 public evidence vocabulary. Never accept dynamic artifact field names.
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
CASES = ("preflight", "static-audit-inputs", "external-receipts", "first-sdk-loop", "operator-cleanup") + tuple(
    case for names in PLAN.values() for case in names)
EXTERNAL = ("native-create-response-loss", "native-delete-response-loss", "observer-failure")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_environment(environ):
    # Check names only: never echo inherited values, especially credentials.
    forbidden = {"VIRTUAL_ENV", "CONDA_PREFIX", "LD_PRELOAD", "LD_LIBRARY_PATH",
                 "E10_NATIVE_API_KEY", "E2B_API_KEY", "OPEN_SANDBOX_API_KEY"}
    require(not any(name.startswith(("PYTHON", "PIP_", "UV_", "DYLD_")) or name in forbidden
                    for name in environ), "inherited interpreter, installer or credential environment")


def check_runtime():
    require(sys.implementation.name == "cpython" and platform.python_version() == "3.12.3",
            "CPython 3.12.3 required")
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "Linux x86_64 required")
    require(sys.flags.isolated and sys.flags.no_site, "bootstrap requires -I -S")
    require(sys.prefix == sys.base_prefix and
            not (Path(sys.executable).parent.parent / "pyvenv.cfg").exists(),
            "bootstrap must not be a virtual environment")


def verify_file(path, expected=None):
    require(path.is_absolute() and path.is_file() and not path.is_symlink(), "absolute regular input required")
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
        digest = digest.hexdigest()
    if expected is not None:
        require(type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected) and digest == expected,
                "approved input SHA256 mismatch")
    return digest


def check_spec(path, expected):
    verify_file(path, expected)
    require(path.stat().st_size <= 1 << 20, "bounded spec required")
    spec = json.loads(path.read_bytes())
    require(type(spec["timeout_max_seconds"]) is int and 300 <= spec["timeout_max_seconds"] < 86400,
            "E10a-v2 timeout_max_seconds required")
    verify_file(Path(spec["shim_binary"]), spec["shim_sha256"])
    for name in ("cache_receipt", "version_receipt", "native_timeout_receipt"):
        verify_file(Path(spec[name]))


def load_snapshot():
    manifest = json.loads(MANIFEST.read_text())
    require((manifest["python"], manifest["platform"], manifest["sdk"]) ==
            ("3.12.3", "linux-x86_64", "2.62.1"), "snapshot tuple mismatch")
    entries = manifest["wheels"]
    require(len(entries) == len({x["filename"] for x in entries}) ==
            len({x["name"].lower().replace("_", "-") for x in entries}), "duplicate wheel")
    expected_lock = []
    for entry in entries:
        require(re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", entry["filename"]) and
                re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), "invalid wheel record")
        expected_lock.append(f'{entry["name"]}=={entry["version"]} --hash=sha256:{entry["sha256"]}')
    actual_lock = [line for line in LOCK.read_text().splitlines() if line and not line.startswith("#")]
    require(actual_lock == expected_lock, "requirements and wheel snapshot disagree")
    return entries


def copy_snapshot(source, destination, entries):
    require(source.is_absolute() and source.is_dir() and not source.is_symlink(),
            "absolute wheelhouse directory required")
    require({p.name for p in source.iterdir()} == {e["filename"] for e in entries},
            "missing or unknown wheelhouse entry")
    for entry in entries:
        wheel = source / entry["filename"]
        require(wheel.is_file() and not wheel.is_symlink(), "regular non-symlink wheel required")
        target = destination / wheel.name
        shutil.copyfile(wheel, target)
        require(hashlib.sha256(target.read_bytes()).hexdigest() == entry["sha256"],
                "wheel SHA256 mismatch")


def installer_command(python, wheelhouse, lock):
    return [str(python), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
            "install", "--no-index", "--no-cache-dir", "--require-hashes", "--only-binary=:all:",
            "--no-compile", "--find-links", str(wheelhouse), "-r", str(lock)]


def prepare(wheelhouse, venv, python_sha256, spec, spec_sha256):
    check_environment(os.environ)
    check_runtime()
    verify_file(Path(sys.executable).resolve(), python_sha256)
    check_spec(spec, spec_sha256)
    entries = load_snapshot()
    require(venv.is_absolute() and not venv.exists() and not venv.is_symlink(),
            "fresh absolute venv path required")
    require(venv.parent.is_dir(), "venv parent missing")
    os.umask(0o077)
    # Copy and hash before executing any wheel. Installation reads only this private snapshot.
    with tempfile.TemporaryDirectory(prefix="e10-wheels-", dir=venv.parent) as directory:
        snapshot = Path(directory)
        copy_snapshot(wheelhouse, snapshot, entries)
        lock = snapshot / "requirements.lock"
        shutil.copyfile(LOCK, lock)
        # No inherited config/proxy/index variables enter venv, ensurepip or pip.
        env = {"PATH": "/usr/bin:/bin", "HOME": directory, "LANG": "C.UTF-8",
               "PIP_CONFIG_FILE": os.devnull}
        subprocess.run([sys.executable, "-I", "-S", "-m", "venv", "--without-pip", str(venv)],
                       env=env, check=True)
        python = venv / "bin/python"
        subprocess.run([str(python), "-I", "-m", "ensurepip", "--default-pip"], env=env, check=True)
        subprocess.run(installer_command(python, snapshot, lock), env=env, check=True)
        subprocess.run([str(python), "-I", "-m", "pip", "--isolated", "check"], env=env, check=True)
        # The runtime wrapper preserves E10_PYTHON's one-executable interface and isolates sys.path.
        launcher = venv / "e10-python"
        launcher.write_text('#!/bin/sh\nexec "$(dirname "$0")/bin/python" -I "$@"\n')
        launcher.chmod(0o700)
        subprocess.run([str(launcher), "-c",
                        "from importlib.metadata import version; from e2b import Sandbox; "
                        "assert version('e2b') == '2.62.1'"], env=env, check=True)
    print("Prepared verified offline SDK snapshot (CPython 3.12.3, e2b 2.62.1)")


def export_summary(source, target):
    require(source.is_file() and not source.is_symlink() and source.stat().st_size <= 1 << 20,
            "bounded regular results file required")
    raw = source.read_bytes()
    data = json.loads(raw)
    require(data["schema"] == "osep0027-e10a-v2", "E10a-v2 schema required")
    cases = data["cases"]
    require(type(cases) is dict and set(cases) == set(CASES) and
            data["denominator"] == {group: list(names) for group, names in PLAN.items()},
            "complete frozen E10a-v2 denominator required")
    statuses = [item["result"] for item in cases.values()]
    require(all(status in STATUSES for status in statuses), "unknown case status")
    overall = "FAIL" if "FAIL" in statuses else "NOT_RUN" if "NOT_RUN" in statuses else "PASS"
    require(data["result"] == overall, "aggregate result disagrees with denominator")
    # Project only fixed names/enums, bounded numbers and hashes. All raw text stays private.
    projected = {}
    for name in CASES:
        projected[name] = {"result": cases[name]["result"]}
        if "elapsed_s" in cases[name]:
            value = cases[name]["elapsed_s"]
            require(type(value) in {int, float} and math.isfinite(value) and 0 <= value <= 3600,
                    "invalid case timing")
            projected[name]["elapsed_s"] = value
    summary = {"schema": "osep0027-e10b-ci-summary-v1", "result": overall,
               "counts": {status: statuses.count(status) for status in STATUSES},
               "denominator": PLAN, "cases": projected,
               "coverage": {group: {status: sum(cases[name]["result"] == status for name in names)
                                     for status in STATUSES} for group, names in PLAN.items()},
               "results_sha256": hashlib.sha256(raw).hexdigest(),
               "wheel_manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
               "requirements_sha256": hashlib.sha256(LOCK.read_bytes()).hexdigest(),
               "private_sources_published": False, "independent_source_readback": "NOT_RUN",
               "claim": "complete_status_projection_requires_private_source_review"}
    if "process_mode" in data:
        require(data["process_mode"] in ("serve", "separate"), "unknown process mode")
        summary["process_mode"] = data["process_mode"]
    hashes = {}
    evidence = data.get("versions", {}).get("evidence", {})
    for key in ("cache_receipt_sha256", "version_receipt_sha256"):
        if key in evidence:
            hashes[key] = evidence[key]
    if "timeout_policy" in data:
        hashes["native_timeout_receipt_sha256"] = data["timeout_policy"]["receipt_sha256"]
    for key in ("measured_shim_sha256", "tls_ca_sha256"):
        if data.get(key) is not None:
            hashes[key] = data[key]
    for case in EXTERNAL:
        if case in data.get("external_evidence", {}):
            hashes[case] = data["external_evidence"][case]["sha256"]
    for key, value in hashes.items():
        require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "invalid receipt hash")
    summary["receipt_sha256"] = hashes
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=False)
    with target.open("x") as stream:
        json.dump(summary, stream, indent=2)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("prepare")
    install.add_argument("--wheelhouse", type=Path, required=True)
    install.add_argument("--venv", type=Path, required=True)
    install.add_argument("--python-sha256", required=True)
    install.add_argument("--spec", type=Path, required=True)
    install.add_argument("--spec-sha256", required=True)
    summary = commands.add_parser("summary")
    summary.add_argument("--source", type=Path, required=True)
    summary.add_argument("--target", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.wheelhouse, args.venv, args.python_sha256, args.spec, args.spec_sha256)
        else:
            export_summary(args.source, args.target)
    except Exception:
        # Never print values or exception messages from a credential-bearing environment.
        print("E10 CI preparation/summary rejected; inspect trusted runner privately", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
