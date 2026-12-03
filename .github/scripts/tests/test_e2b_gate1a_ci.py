"""Local fixtures only: no credentials, network, lab or runner registration."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "e2b-gate1a-prepare.py"
SPEC = importlib.util.spec_from_file_location("e10_ci", SCRIPT)
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)


class SupplyChainTest(unittest.TestCase):
    def test_lock_and_manifest_match(self):
        entries = ci.load_snapshot()
        self.assertEqual(len(entries), 28)
        sdk = next(e for e in entries if e["name"] == "e2b")
        self.assertEqual(sdk["version"], "2.62.1")
        self.assertEqual(sdk["sha256"], "67f43430ae8ba323e3196a46a53a332dec08172ecd2c12d6dd4b64700dfc77df")

    def test_inherited_path_installer_and_credential_rejected(self):
        for name in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PIP_EXTRA_INDEX_URL",
                     "PIP_CONFIG_FILE", "UV_INDEX", "VIRTUAL_ENV", "CONDA_PREFIX",
                     "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
                     "E10_NATIVE_API_KEY", "E2B_API_KEY", "OPEN_SANDBOX_API_KEY"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                ci.check_environment({name: ""})
        ci.check_environment({"PATH": "/usr/bin:/bin", "GITHUB_RUN_ID": "123"})

    def test_runtime_rejects_other_python_patch_or_platform(self):
        with patch.object(ci.platform, "python_version", return_value="3.12.4"):
            with self.assertRaises(ValueError):
                ci.check_runtime()
        with patch.object(ci.platform, "python_version", return_value="3.12.3"), \
             patch.object(ci.platform, "system", return_value="Darwin"):
            with self.assertRaises(ValueError):
                ci.check_runtime()

    def test_bootstrap_rejects_polluted_environment_before_any_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "executed"
            (root / "sitecustomize.py").write_text(f"open({str(marker)!r}, 'w').close()")
            target = root / "venv"
            env = {"PATH": os.defpath, "PYTHONPATH": str(root),
                   "E10_NATIVE_API_KEY": "secret-fixture-never-print"}
            result = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "prepare",
                                     "--wheelhouse", str(root), "--venv", str(target),
                                     "--python-sha256", "0" * 64, "--spec", str(root / "spec.json"),
                                     "--spec-sha256", "0" * 64],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("secret-fixture", result.stdout + result.stderr)
            self.assertFalse(marker.exists())
            self.assertFalse(target.exists())

    def test_installer_cannot_fall_back_to_network_sdist_or_unhashed_wheel(self):
        args = ci.installer_command(Path("/python"), Path("/wheels"), Path("/lock"))
        for flag in ("-I", "--isolated", "--no-index", "--no-cache-dir", "--require-hashes", "--only-binary=:all:"):
            self.assertIn(flag, args)
        self.assertNotIn("--no-deps", args)

    def test_approved_spec_shim_hash_and_maximum_required_before_credentials(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "shim"
            binary.write_bytes(b"fixture-binary")
            receipt = root / "receipt"
            receipt.write_bytes(b"private-source")
            spec = root / "spec.json"
            data = {"shim_binary": str(binary), "shim_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                    "cache_receipt": str(receipt), "version_receipt": str(receipt), "native_timeout_receipt": str(receipt), "timeout_max_seconds": 300}
            spec.write_text(json.dumps(data))
            expected = hashlib.sha256(spec.read_bytes()).hexdigest()
            ci.check_spec(spec, expected)
            with self.assertRaises(ValueError):
                ci.check_spec(spec, "0" * 64)
            binary.write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                ci.check_spec(spec, expected)
            data["timeout_max_seconds"] = True
            spec.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                ci.check_spec(spec, hashlib.sha256(spec.read_bytes()).hexdigest())

    def test_wheelhouse_unknown_missing_corrupt_and_symlink_rejected(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            target = root / "target"
            target.mkdir()
            wheel = source / "fixture-1-py3-none-any.whl"
            entry = {"filename": wheel.name, "sha256": hashlib.sha256(b"fixture").hexdigest()}
            with self.assertRaises(ValueError):
                ci.copy_snapshot(source, target, [entry])
            wheel.write_bytes(b"fixture")
            unknown = source / "unexpected.whl"
            unknown.write_bytes(b"extra")
            with self.assertRaises(ValueError):
                ci.copy_snapshot(source, target, [entry])
            unknown.unlink()
            wheel.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                ci.copy_snapshot(source, target, [entry])
            wheel.unlink()
            other = root / "other.whl"
            other.write_bytes(b"fixture")
            wheel.symlink_to(other)
            with self.assertRaises(ValueError):
                ci.copy_snapshot(source, target, [entry])
            wheel.unlink()
            wheel.write_bytes(b"fixture")
            ci.copy_snapshot(source, target, [entry])
            self.assertEqual((target / wheel.name).read_bytes(), b"fixture")


class ArtifactTest(unittest.TestCase):
    def fixture(self):
        return {"schema": "osep0027-e10a-v2", "result": "NOT_RUN",
                "denominator": {key: list(names) for key, names in ci.PLAN.items()},
                "cases": {name: {"result": "NOT_RUN"} for name in ci.CASES}}

    def project(self, root, data):
        source = root / "results.json"
        source.write_text(json.dumps(data))
        target = root / "artifact" / "summary.json"
        ci.export_summary(source, target)
        return json.loads(target.read_text()), target.read_text()

    def test_free_text_keys_ids_credentials_and_logs_never_exported(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture()
            data["native_key"] = "secret-fixture"
            data["cases"]["preflight"] = {"result": "PASS", "reason": "secret-fixture", "elapsed_s": 1.25}
            data["cases"]["static-audit-inputs"]["logs"] = "secret-fixture"
            data["versions"] = {"evidence": {"cache_receipt_sha256": "a" * 64}, "secret-fixture": "secret-fixture"}
            data["timeout_policy"] = {"receipt_sha256": "b" * 64, "detail": "secret-fixture"}
            summary, raw = self.project(Path(directory), data)
            self.assertNotIn("secret-fixture", raw)
            self.assertEqual(summary["counts"], {"PASS": 1, "FAIL": 0, "NOT_RUN": 94})
            self.assertEqual(summary["result"], "NOT_RUN")
            self.assertEqual(set(summary["cases"]), set(ci.CASES))
            self.assertEqual(summary["cases"]["preflight"], {"result": "PASS", "elapsed_s": 1.25})
            self.assertEqual(summary["receipt_sha256"], {"cache_receipt_sha256": "a" * 64,
                                                        "native_timeout_receipt_sha256": "b" * 64})
            self.assertEqual(summary["independent_source_readback"], "NOT_RUN")

    def test_fake_green_or_unknown_status_or_empty_denominator_rejected(self):
        for fault in ("fake-green", "unknown-status", "empty", "unknown-case", "changed-plan", "schema", "nan", "mode", "hash"):
            data = self.fixture()
            if fault == "fake-green": data["result"] = "PASS"
            if fault == "unknown-status": data["cases"]["preflight"]["result"] = "secret-fixture"
            if fault == "empty": data["cases"] = {}
            if fault == "unknown-case": data["cases"]["secret-fixture"] = {"result": "PASS"}
            if fault == "changed-plan": data["denominator"]["T1"] = []
            if fault == "schema": data["schema"] = "unknown"
            if fault == "nan": data["cases"]["preflight"]["elapsed_s"] = float("nan")
            if fault == "mode": data["process_mode"] = "secret-fixture"
            if fault == "hash": data["versions"] = {"evidence": {"cache_receipt_sha256": "secret-fixture"}}
            with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.project(Path(directory), data)

    def test_failure_wins_over_not_run(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture()
            data["result"] = "FAIL"
            data["cases"]["preflight"]["result"] = "FAIL"
            summary, _ = self.project(Path(directory), data)
            self.assertEqual(summary["result"], "FAIL")


if __name__ == "__main__":
    unittest.main()
