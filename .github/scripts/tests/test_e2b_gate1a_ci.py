# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Local fixtures only: no credentials, network, lab or runner registration."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "e2b-gate1a-prepare.py"
SPEC = importlib.util.spec_from_file_location("e10_ci", SCRIPT)
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)


class SupplyChainTest(unittest.TestCase):
    def test_lock_and_manifest_match(self):
        entries = ci.load_snapshot()
        self.assertEqual(len(entries), 27)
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
        with patch.object(ci.platform, "python_version", return_value="3.12.16"), \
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
        args = ci.installer_command(Path("/python"), Path("/wheels"), Path("/lock"), Path("/report"))
        for flag in ("-I", "--isolated", "--no-index", "--no-cache-dir", "--require-hashes", "--only-binary=:all:", "--report"):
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
            self.assertEqual(ci.check_spec(spec, expected), data)
            for key in ("wheelhouse_manifest", "install_receipt"):
                spec.write_text(json.dumps(dict(data, **{key: "/unexpected"})))
                with self.assertRaises(ValueError):
                    ci.check_spec(spec, hashlib.sha256(spec.read_bytes()).hexdigest())
            spec.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                ci.check_spec(spec, "0" * 64)
            spec.write_text(json.dumps(dict(data, shim_sha256=None)))
            with self.assertRaises(ValueError):
                ci.check_spec(spec, hashlib.sha256(spec.read_bytes()).hexdigest())
            spec.write_text(json.dumps(data))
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


class VerifyStepTest(unittest.TestCase):
    def test_verify_rejects_shell_tracing_and_missing_credentials_before_setup(self):
        # Exercise the credential-bearing block without a YAML dependency or a real lab.
        workflow = SCRIPT.parents[1] / "workflows" / "e2b-shim-gate1a.yml"
        step = workflow.read_text().split("        id: verify\n", 1)[1].split("\n      - name:", 1)[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        marker = "test-only-native-value"
        for mode, expected in (("inherited", 2), ("explicit", 2), ("unset", 1), ("empty", 1), ("normal", 0)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                stub = root / "scripts/fast-sandbox-env/integration-env.sh"
                stub.parent.mkdir(parents=True)
                stub.write_text('#!/bin/sh\ntest "$1" = verify-e2b-compat && test -n "${E10_NATIVE_API_KEY:+set}"\n')
                stub.chmod(0o700)
                env = dict(PATH=os.defpath, RUNNER_TEMP=directory, GITHUB_RUN_ID="71", GITHUB_RUN_ATTEMPT="3")
                if mode != "unset":
                    env["E10_NATIVE_API_KEY"] = "" if mode == "empty" else marker
                if mode == "inherited":
                    env["SHELLOPTS"] = "xtrace"
                cmd = ["bash", "--noprofile", "--norc", "-euo", "pipefail"]
                if mode == "explicit":
                    cmd.append("-x")
                result = subprocess.run([*cmd, "-c", script], env=env, cwd=root, timeout=5,
                                        capture_output=True, text=True)
                self.assertNotIn(marker, result.stdout + result.stderr)
                self.assertEqual(result.returncode, expected)
                self.assertEqual((root / "e2b-gate1a-private-71-3").exists(), mode == "normal")


class ArtifactTest(unittest.TestCase):
    def fixture(self):
        return {"schema": "osep0027-e10a-v2", "result": "NOT_RUN",
                "denominator": {key: list(names) for key, names in ci.PLAN.items()},
                "cases": {name: {"result": "NOT_RUN"} for name in ci.CASES}}

    REPORT = b'{"fixture":1}'
    INSTALL_HASH = hashlib.sha256(REPORT).hexdigest()

    def sdk_fixture(self, state="hot"):
        data = self.fixture()
        for name in ci.PRE_IMPORT:
            data["cases"][name]["result"] = "PASS"
        data["sdk_identity"] = {"dependencies": {
            "assessment": "matched_operator_receipts",
            "manifest_sha256": hashlib.sha256(ci.MANIFEST.read_bytes()).hexdigest(),
            "install_sha256": self.INSTALL_HASH,
        }}
        data["first_create_cache_state"] = {"case": "first-sdk-loop", "operator_supplied": state}
        return data

    def project(self, root, data, state="hot"):
        source, report = root / "results.json", root / "install.json"
        source.write_text(json.dumps(data))
        report.write_bytes(self.REPORT)
        target = root / "artifact" / "summary.json"
        ci.export_summary(source, target, install_report=report, cache_state=state)
        return json.loads(target.read_text()), target.read_text()

    def test_free_text_keys_ids_credentials_and_logs_never_exported(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture()
            data["native_key"] = "secret-fixture"
            data["first_create_cache_state"] = {"case": "first-sdk-loop", "operator_supplied": "hot"}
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

    def test_runner_failure_is_independent_of_case_results_and_redacted(self):
        for phase in ("preflight", "sdk-import", "shim-setup", "functional", "shim-stop"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                data = self.fixture()
                data.update(result="FAIL", runner_failure=dict(phase=phase, error_type="private", reason="private"))
                summary, raw = self.project(Path(directory), data)
                self.assertNotIn('"private"', raw)
                self.assertEqual(summary["runner_failure"], {"phase": phase})
                self.assertEqual(summary["result"], "FAIL")
                self.assertEqual(summary["counts"], {"FAIL": 0, "PASS": 0, "NOT_RUN": 95})

    def test_invalid_runner_failure_or_conflicting_total_is_rejected(self):
        for failure, result in ((None, "NOT_RUN"), ([], "FAIL"), ({}, "FAIL"),
                                ({"phase": "private"}, "FAIL"), ({"phase": "shim-stop"}, "NOT_RUN")):
            data = dict(self.fixture(), result=result, runner_failure=failure)
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.project(Path(directory), data)

    def test_new_counts_and_groups_are_consistent(self):
        data = self.fixture()
        data.update(total_cases=95, core_cases=list(ci.CASES[:5]), counts={"PASS": 0, "FAIL": 0, "NOT_RUN": 95})
        data["coverage"] = {k: {"NOT_RUN": len(v), "PASS": 0, "FAIL": 0} for k, v in ci.PLAN.items()}
        with tempfile.TemporaryDirectory() as directory:
            summary, _ = self.project(Path(directory), data)
            for key in ("counts", "core_cases", "total_cases", "coverage"):
                self.assertEqual(summary[key], data[key])
        for key, value in (("total_cases", 90), ("core_cases", []), ("coverage", {}),
                           ("counts", {"PASS": False, "FAIL": 0, "NOT_RUN": 95})):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.project(Path(directory), dict(data, **{key: value}))

    def test_every_unobservable_leaf_must_remain_unattempted(self):
        self.assertEqual(len(set(ci.UNOBSERVED)), 32)
        for case in ci.UNOBSERVED:
            for status in ("PASS", "FAIL"):
                data = self.sdk_fixture()
                data["cases"][case]["result"] = status
                if status == "FAIL":
                    data["result"] = "FAIL"
                with self.subTest(case=case, status=status), tempfile.TemporaryDirectory() as directory:
                    with self.assertRaisesRegex(ValueError, "unsupported product verdict"):
                        self.project(Path(directory), data)
                    self.assertFalse((Path(directory) / "artifact").exists())

    def test_every_executable_case_after_import_requires_installation_evidence(self):
        for case in set(ci.CASES) - set(ci.UNOBSERVED) - {"preflight", "static-audit-inputs"}:
            for status in ("PASS", "FAIL"):
                data = self.sdk_fixture()
                del data["sdk_identity"]
                data["cases"][case]["result"] = status
                if case == "first-sdk-loop":
                    data["cases"][case]["cache_state"] = "hot"
                if status == "FAIL":
                    data["result"] = "FAIL"
                with self.subTest(case=case, status=status), tempfile.TemporaryDirectory() as directory:
                    with self.assertRaisesRegex(ValueError, "missing SDK installation evidence"):
                        self.project(Path(directory), data)

    def test_prerequisites_cannot_be_skipped(self):
        for case in ("preflight", "static-audit-inputs"):
            data = self.sdk_fixture()
            data["cases"][case]["result"] = "NOT_RUN"
            data["cases"]["first-sdk-loop"].update(result="PASS", cache_state="hot")
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ValueError, "incomplete SDK prerequisites"):
                    self.project(Path(directory), data)

    def test_completed_preflight_requires_cache_label_even_if_import_fails(self):
        for phase in ("preflight", "static-audit-inputs", "sdk-import"):
            data = self.fixture()
            data["cases"]["preflight"]["result"] = "PASS"
            if phase == "static-audit-inputs":
                data["cases"]["static-audit-inputs"]["result"] = "FAIL"
                data["result"] = "FAIL"
            if phase == "sdk-import":
                data["cases"]["static-audit-inputs"]["result"] = "PASS"
                data.update(result="FAIL", runner_failure={"phase": "sdk-import"})
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaisesRegex(ValueError, "first-create cache label"):
                    self.project(root, data)
                self.assertFalse((root / "artifact").exists())
                data["first_create_cache_state"] = {"case": "first-sdk-loop", "operator_supplied": "hot"}
                summary, _ = self.project(root, data)
                self.assertEqual(summary["result"], data["result"])
                self.assertEqual(summary["cases"]["first-sdk-loop"]["result"], "NOT_RUN")
                self.assertNotIn("install_sha256", summary["receipt_sha256"])

    def test_executed_first_loop_requires_its_own_cache_state(self):
        for verdict in ("PASS", "FAIL"):
            data = self.sdk_fixture()
            data["cases"]["first-sdk-loop"]["result"] = verdict
            if verdict == "FAIL":
                data["result"] = "FAIL"
            with self.subTest(verdict=verdict), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ValueError, "first SDK loop cache label"):
                    self.project(Path(directory), data)
                self.assertFalse((Path(directory) / "artifact").exists())

    def test_first_create_is_labelled_with_the_operator_claim(self):
        for state in ("cold", "hot"):
            for verdict in ("PASS", "FAIL"):
                data = self.sdk_fixture(state)
                data["cases"]["first-sdk-loop"].update(result=verdict, cache_state=state)
                if verdict == "FAIL":
                    data["result"] = "FAIL"
                with self.subTest(state=state, verdict=verdict), tempfile.TemporaryDirectory() as directory:
                    summary, _ = self.project(Path(directory), data, state)
                    self.assertEqual(summary["first_create_cache_state"], data["first_create_cache_state"])
                    self.assertEqual(summary["requested_cache_state"], state)
                    self.assertEqual(summary["receipt_sha256"]["install_sha256"], self.INSTALL_HASH)
                    self.assertEqual(summary["result"], data["result"])

    def test_missing_or_contradictory_cache_labels_cannot_publish(self):
        for fault in ("missing", "type", "extra", "case", "unknown", "dispatch", "detail", "invalid-input"):
            data = self.sdk_fixture()
            data["cases"]["first-sdk-loop"].update(result="PASS", cache_state="hot")
            label = data["first_create_cache_state"]
            if fault == "missing": del data["first_create_cache_state"]
            if fault == "type": data["first_create_cache_state"] = "hot"
            if fault == "extra": label["private"] = "secret"
            if fault == "case": label["case"] = "expiry"
            if fault == "unknown": label["operator_supplied"] = "private"
            if fault == "detail": data["cases"]["first-sdk-loop"]["cache_state"] = "cold"
            state = {"dispatch": "cold", "invalid-input": "private"}.get(fault, "hot")
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.project(Path(directory), data, state)

    def test_duplicate_status_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory) / "evidence", Path(directory) / "out" / "summary.json"
            source.write_text('{"result":"FAIL",' + json.dumps(self.fixture())[1:])
            with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
                ci.export_summary(source, target, install_report=Path(directory) / "install.json", cache_state="cold")
            self.assertFalse(target.exists())

    def test_receipts_must_match_the_pinned_ci_environment(self):
        data = self.sdk_fixture()
        data["cases"]["first-sdk-loop"].update(result="PASS", cache_state="hot")
        data["spec_sha256"] = "b" * 64
        with tempfile.TemporaryDirectory() as directory:
            summary, _ = self.project(Path(directory), data)
            self.assertEqual(summary["receipt_sha256"], {"spec_sha256": "b" * 64, "install_sha256": self.INSTALL_HASH})
        for key, value in (("assessment", "operator_supplied_unverified"), ("manifest_sha256", "0" * 64),
                           ("install_sha256", "private"), ("install_sha256", "a" * 64)):
            data = self.sdk_fixture()
            data["cases"]["first-sdk-loop"].update(result="PASS", cache_state="hot")
            data["sdk_identity"]["dependencies"][key] = value
            with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.project(Path(directory), data)
        for identity in (None, {}, {"dependencies": []}, {"dependencies": {}}):
            data = self.sdk_fixture()
            data["cases"]["first-sdk-loop"].update(result="PASS", cache_state="hot")
            data["sdk_identity"] = identity
            with self.subTest(identity=identity), tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                self.project(Path(directory), data)

    def test_summary_cli_rejects_duplicate_fields_without_echoing_input(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory) / "input", Path(directory) / "out" / "summary.json"
            source.write_text('{"private-name":"secret-fixture","private-name":1}')
            result = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "summary", "--source", str(source),
                                     "--install-report", str(Path(directory) / "install.json"), "--cache-state", "hot",
                                     "--target", str(target)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(target.exists())
            for text in ("secret-fixture", "private-name", directory):
                self.assertNotIn(text, result.stdout + result.stderr)

    def test_failure_wins_over_not_run(self):
        with tempfile.TemporaryDirectory() as directory:
            data = self.fixture()
            data["result"] = "FAIL"
            data["cases"]["preflight"]["result"] = "FAIL"
            summary, _ = self.project(Path(directory), data)
            self.assertEqual(summary["result"], "FAIL")
            self.assertEqual(summary["requested_cache_state"], "hot")
            self.assertNotIn("first_create_cache_state", summary)
            self.assertNotIn("install_sha256", summary["receipt_sha256"])


if __name__ == "__main__":
    unittest.main()
