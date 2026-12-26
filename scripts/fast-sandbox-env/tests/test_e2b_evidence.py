# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Disposable input validation and report tests without an SDK installation."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("evidence", ROOT / "verify/e2b_evidence.py")
e10 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(e10)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = patch.dict(os.environ, E10_NATIVE_API_KEY="test-native-key")
        self.key.start()
        self.addCleanup(self.key.stop)

    def dependency_inputs(self):
        manifest, report = self.root / "manifest.json", self.root / "install.json"
        paths = dict(wheelhouse_manifest=str(manifest), install_receipt=str(report))
        installed = {"pip": "26.0", "e2b": "2.62.1", "httpx": "0.29.0"}
        wheels = [dict(name=name, version=installed[name], filename=f"{name}-{installed[name]}-py3-none-any.whl",
                       sha256=sha) for name, sha in (("e2b", e10.SDK_WHEEL_SHA256), ("httpx", "b"*64))]
        lock = dict(python=e10.platform.python_version(), platform="linux-x86_64", sdk=e10.SDK_VERSION, wheels=wheels)
        manifest.write_text(json.dumps(lock))
        items = [dict(metadata=dict(name=w["name"], version=w["version"]),
                      download_info=dict(url="file:///private-fixture/" + w["filename"],
                                         archive_info={"hashes": {"sha256": w["sha256"]}})) for w in wheels]
        receipt = dict(version="1", pip_version="26.0", install=items,
                       environment={"python_full_version": lock["python"], "platform_machine": "x86_64",
                                    "sys_platform": "linux"})
        report.write_text(json.dumps(receipt))
        return paths, installed, manifest, report, receipt

    def test_receipts_require_the_current_linux_amd64_runtime(self):
        paths, installed, *_ = self.dependency_inputs()
        for system, machine in (("darwin", "x86_64"), ("linux", "aarch64"), ("win32", "amd64")):
            with (self.subTest(system=system, machine=machine), patch.object(e10.sys, "platform", system),
                  patch.object(e10.platform, "machine", return_value=machine)):
                with self.assertRaisesRegex(e10.CheckFailed, "Linux/amd64"):
                    e10.dependencies(paths, installed)
                self.assertEqual(e10.dependencies({}, installed)["assessment"], "operator_supplied_unverified")

    @patch.object(e10.sys, "platform", "linux")
    @patch.object(e10.platform, "machine", lambda: "x86_64")
    def test_dependency_receipts_require_same_python_installer_wheels_and_versions(self):
        paths, installed, manifest, report, receipt = self.dependency_inputs()
        items = receipt["install"]
        result = e10.dependencies(paths, installed)
        self.assertEqual(result["manifest_sha256"], e10.digest(manifest))
        self.assertEqual(result["install_sha256"], e10.digest(report))
        self.assertNotIn("private-fixture", json.dumps(result))
        self.assertEqual(e10.dependencies({}, installed)["assessment"], "operator_supplied_unverified")
        for actual in (dict(installed, httpx="0.28"), dict(installed, extra="1"), dict(installed, pip="25")):
            with self.assertRaises(AssertionError):
                e10.dependencies(paths, actual)
        with self.assertRaises(AssertionError):
            e10.dependencies({"install_receipt": str(report)}, installed)
        for invalid in (dict(receipt, install=items[:1]), dict(receipt, install=items*2),
                        dict(receipt, environment=dict(receipt["environment"], python_full_version="3.11.2"))):
            report.write_text(json.dumps(invalid))
            with self.assertRaises(AssertionError):
                e10.dependencies(paths, installed)
        items[1]["download_info"]["archive_info"]["hashes"]["sha256"] = "c"*64
        report.write_text(json.dumps(receipt))
        with self.assertRaises(AssertionError):
            e10.dependencies(paths, installed)

    @patch.object(e10.sys, "platform", "linux")
    @patch.object(e10.platform, "machine", lambda: "x86_64")
    def test_malformed_installation_inputs_have_safe_field_reasons(self):
        for field in ("environment", "install", "metadata", "download_info", "archive_info", "hashes", "sha256"):
            paths, installed, manifest, report, receipt = self.dependency_inputs()
            item = receipt["install"][0]
            info = item["download_info"]
            for obj in (receipt, item, info, info["archive_info"], info["archive_info"]["hashes"]):
                if field in obj:
                    del obj[field]
                    break
            report.write_text(json.dumps(receipt))
            with self.subTest(field=field), self.assertRaisesRegex(e10.CheckFailed, field):
                e10.dependencies(paths, installed)
        paths, installed, manifest, report, receipt = self.dependency_inputs()
        for invalid in (None, {}, "private-value", [None], [{"name": []}]):
            lock = json.loads(manifest.read_text())
            manifest.write_text(json.dumps(dict(lock, wheels=invalid)))
            with self.subTest(invalid=invalid), self.assertRaisesRegex(e10.CheckFailed, "wheel"):
                e10.dependencies(paths, installed)

    def test_results_count_core_and_groups_once(self):
        results = e10.Results(self.root)
        with results.case("preflight"):
            pass
        with results.case("expiry"):
            raise e10.CheckFailed("expiry failed")
        data = json.loads((self.root / "results.json").read_text())
        leaves = [leaf for names in data["denominator"].values() for leaf in names]
        self.assertEqual(len(set(leaves)), 90)
        self.assertEqual(len(data["core_cases"]), 5)
        self.assertEqual(data["total_cases"], 95)
        self.assertEqual(set(data["cases"]), set(leaves + data["core_cases"]))
        self.assertEqual(data["counts"], {"PASS": 1, "FAIL": 1, "NOT_RUN": 93})
        self.assertEqual(data["coverage"]["T5"]["FAIL"], 1)

    def test_non_json_details_fail_without_corrupting_the_report(self):
        cycle = []
        cycle.append(cycle)
        deep = 1
        for _ in range(40):
            deep = [deep]
        invalid = [float("nan"), float("inf"), float("-inf"), object(), cycle, deep,
                   {1: "key"}, {"value": [{"nested": {None: False}}]}, 10**5000,
                   ["x" * (e10.LIMIT // 2)] * 2]
        for index, value in enumerate(invalid):
            with self.subTest(index=index):
                results = e10.Results(self.root)
                with results.case("expiry") as details:
                    details.update(private="discard-me", measurement=value)
                with results.case("expiry") as details:
                    details["samples"] = [{"elapsed_s": 0.25, "ready": True, "error": None}]
                body = (self.root / "results.json").read_text()
                self.assertNotIn("discard-me", body)
                data = json.loads(body, parse_constant=self.fail)
                case = data["cases"]["expiry"]
                self.assertEqual(case["result"], "FAIL")
                self.assertEqual(case["reason"], "invalid case details")
                self.assertEqual(case["later_attempts"][0]["result"], "PASS")
                self.assertEqual(data["first_failure"], {"case": "expiry", "error_type": "CheckFailed"})
                self.assertEqual(data["counts"], {"PASS": 0, "FAIL": 1, "NOT_RUN": 94})
                self.assertEqual(data["coverage"]["T5"]["FAIL"], 1)

    def test_bad_details_preserve_the_primary_failure_and_interrupt(self):
        results = e10.Results(self.root)
        with results.case("expiry") as details:
            details["opaque"] = object()
            raise e10.CheckFailed("original failure")
        with self.assertRaises(e10.RunInterrupted), results.case("expiry") as details:
            details["bad"] = float("nan")
            raise e10.RunInterrupted("discard-me")
        data = json.loads((self.root / "results.json").read_text(), parse_constant=self.fail)
        case = data["cases"]["expiry"]
        self.assertEqual(case["reason"], "original failure")
        retry, = case["later_attempts"]
        self.assertEqual(retry["error_type"], "RunInterrupted")
        self.assertNotIn("bad", retry)
        self.assertNotIn("reason", retry)

    def test_nested_details_are_snapshotted_before_later_mutation(self):
        results = e10.Results(self.root)
        samples = [{"code": 204}]
        with results.case("expiry") as details:
            details.update(samples=samples, reason=object())
        samples[0]["code"] = object()
        results.save()
        row = json.loads((self.root / "results.json").read_text())["cases"]["expiry"]
        self.assertEqual(row["samples"], [{"code": 204}])
        self.assertEqual(row["result"], "PASS")
        self.assertNotIn("reason", row)

    def test_tls_validation_digest_and_sdk_use_one_private_snapshot(self):
        spec, _ = self.lab()
        source = self.root / "operator.pem"
        original = b"public test CA\n"
        source.write_bytes(original)
        spec.update(listen_ports={"adapter": 18084, "router": 18085}, tls={
            "api_url": "https://lab.test/compat/e2b", "sandbox_url": "https://lab.test",
            "ca_file": str(source)})
        results = e10.Results(self.root)

        def replace_source(*, cafile):
            self.assertEqual(Path(cafile).read_bytes(), original)
            source.write_bytes(b"changed after validation")

        with patch.object(e10.ssl, "create_default_context", side_effect=replace_source) as validate:
            e10.preflight(spec, results)
        validate.assert_called_once()
        pinned = Path(os.environ["SSL_CERT_FILE"])
        self.assertEqual(pinned, Path(spec["tls"]["ca_file"]))
        self.assertEqual(pinned, Path(validate.call_args.kwargs["cafile"]))
        self.assertEqual(pinned.parent, self.root)
        self.assertNotEqual(pinned, source)
        self.assertEqual(pinned.stat().st_mode & 0o777, 0o600)
        self.assertEqual(pinned.read_bytes(), original)
        self.assertEqual(results.data["tls_ca_sha256"], hashlib.sha256(original).hexdigest())

    def test_bad_ca_does_not_publish_a_snapshot_or_change_trust(self):
        spec, _ = self.lab()
        source = self.root / "operator.pem"
        spec.update(listen_ports={"adapter": 18084, "router": 18085}, tls={
            "api_url": "https://lab.test/compat/e2b", "sandbox_url": "https://lab.test",
            "ca_file": str(source)})
        os.environ["SSL_CERT_FILE"] = "unchanged"
        for raw in (b"", b"invalid", b"x" * (e10.LIMIT + 1)):
            with self.subTest(size=len(raw)):
                source.write_bytes(raw)
                before = set(self.root.iterdir())
                with self.assertRaisesRegex(e10.CheckFailed, "TLS ca_file"):
                    e10.preflight(spec, e10.Results(self.root))
                self.assertEqual(os.environ["SSL_CERT_FILE"], "unchanged")
                self.assertEqual(spec["tls"]["ca_file"], str(source))
                self.assertEqual(set(self.root.iterdir()), before)

    def test_ca_copy_change_or_interrupt_aborts_before_installing_trust(self):
        source = self.root / "operator.pem"
        source.write_bytes(b"public test CA")
        tls = {"ca_file": str(source)}
        os.environ["SSL_CERT_FILE"] = "unchanged"

        def change_copy(*, cafile):
            Path(cafile).write_bytes(b"modified during validation")

        for effect, error in ((change_copy, e10.CheckFailed), (e10.RunInterrupted(), e10.RunInterrupted)):
            with self.subTest(error=error), patch.object(e10.ssl, "create_default_context", side_effect=effect):
                with self.assertRaises(error):
                    e10.pin_tls_ca(tls, self.root)
                self.assertEqual(set(self.root.iterdir()), {source})
                self.assertEqual(source.read_bytes(), b"public test CA")
                self.assertEqual(os.environ["SSL_CERT_FILE"], "unchanged")
                self.assertEqual(tls["ca_file"], str(source))

    def test_tls_snapshot_requires_a_private_output_directory(self):
        source = self.root / "operator.pem"
        source.write_text("public fixture CA")
        public = self.root / "public"
        public.mkdir()
        public.chmod(0o755)
        link = self.root / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        for directory in (public, link):
            with self.subTest(directory=directory), patch.object(e10.ssl, "create_default_context") as validate:
                with self.assertRaisesRegex(e10.CheckFailed, "private TLS"):
                    e10.pin_tls_ca({"ca_file": str(source)}, directory)
                validate.assert_not_called()
                self.assertFalse(list(directory.glob("ca-*.pem")))

    def test_tls_observation_must_match_preflight_after_source_replacement(self):
        spec, _ = self.lab()
        source = self.root / "operator.pem"
        source.write_text("public fixture CA")
        spec.update(listen_ports={"adapter": 18084, "router": 18085}, tls={
            "api_url": "https://lab.test/compat/e2b", "sandbox_url": "https://lab.test",
            "ca_file": str(source)})
        results = e10.Results(self.root)
        with patch.object(e10.ssl, "create_default_context"):
            e10.preflight(spec, results)
        pinned = Path(spec["tls"]["ca_file"])
        original = pinned.read_bytes()
        source.write_text("operator input changed")
        with results.case("tls-sdk") as details:
            details["ca_sha256"] = e10.digest(pinned)
        self.assertEqual(results.data["cases"]["tls-sdk"]["result"], "PASS")
        pinned.write_bytes(original + b"\n")
        with results.case("tls-sdk") as details:
            details["ca_sha256"] = e10.digest(pinned)
        pinned.write_bytes(original)
        with results.case("tls-sdk") as details:
            details["ca_sha256"] = e10.digest(pinned)
        data = json.loads((self.root / "results.json").read_bytes())
        row = data["cases"]["tls-sdk"]
        self.assertEqual(row["result"], "FAIL")
        self.assertEqual(row["reason"], "TLS CA differs from preflight")
        self.assertNotEqual(row["ca_sha256"], data["tls_ca_sha256"])
        self.assertEqual(row["later_attempts"][0]["result"], "PASS")
        self.assertEqual(data["coverage"]["T3"]["FAIL"], 1)

    def test_tls_observation_requires_both_measurements(self):
        for expected, actual in ((None, None), ("a" * 64, None), (None, "b" * 64)):
            with self.subTest(expected=expected, actual=actual):
                results = e10.Results(self.root)
                results.data["tls_ca_sha256"] = expected
                with results.case("tls-sdk") as details:
                    if actual:
                        details["ca_sha256"] = actual
                self.assertEqual(results.data["cases"]["tls-sdk"]["result"], "FAIL")

    def test_serialized_report_budget_includes_other_cases_and_retries(self):
        for values in (["x" * 1040000], ["x" * 400000, "α" * 110000]):
            with self.subTest(cases=len(values)):
                results = e10.Results(self.root)
                if len(values) > 1:
                    with results.case("expiry") as details:
                        details["sample"] = values[0]
                with results.case("first-sdk-loop") as details:
                    details.update(cache_state="hot", sample=values[-1])
                with results.case("first-sdk-loop") as details:
                    details.update(cache_state="hot", step="retry")
                with results.case("operator-cleanup"):
                    pass
                raw = (self.root / "results.json").read_bytes()
                self.assertLessEqual(len(raw), e10.LIMIT)
                data = json.loads(raw)
                row = data["cases"]["first-sdk-loop"]
                self.assertEqual(row["result"], "FAIL")
                self.assertEqual(row["reason"], "case details exceed report budget")
                self.assertNotIn("sample", row)
                self.assertEqual(row["cache_state"], "hot")
                self.assertEqual(row["later_attempts"][0]["result"], "PASS")
                self.assertEqual(data["cases"]["operator-cleanup"]["result"], "PASS")
                self.assertEqual(data["first_failure"]["case"], "first-sdk-loop")
                self.assertEqual(data["counts"]["FAIL"], 1)
                if len(values) > 1:
                    self.assertEqual(data["cases"]["expiry"]["sample"], values[0])

    def test_oversize_diagnostic_preserves_failure_and_interrupt(self):
        results = e10.Results(self.root)
        with results.case("expiry") as details:
            details["sample"] = "x" * 1040000
            raise e10.CheckFailed("expired early")
        with self.assertRaises(e10.RunInterrupted), results.case("expiry") as details:
            details["sample"] = "x" * 1040000
            raise e10.RunInterrupted()
        raw = (self.root / "results.json").read_bytes()
        self.assertLessEqual(len(raw), e10.LIMIT)
        row = json.loads(raw)["cases"]["expiry"]
        self.assertEqual(row["reason"], "expired early")
        self.assertNotIn("sample", row)
        self.assertEqual(row["later_attempts"][0]["error_type"], "RunInterrupted")

    def test_overflow_during_interrupt_preserves_control_flow_and_cleanup(self):
        for interrupt in (e10.RunInterrupted, KeyboardInterrupt, SystemExit):
            with self.subTest(interrupt=interrupt):
                results = e10.Results(self.root)
                results.save()
                results.data["external_evidence"] = {"fixture": "x" * e10.LIMIT}
                original = interrupt("discard-me")
                with self.assertRaises(interrupt) as raised:
                    try:
                        with results.case("first-sdk-loop") as details:
                            details.update(cache_state="cold", step="create")
                            raise original
                    finally:
                        with results.case("operator-cleanup") as cleanup:
                            cleanup["confirmed_absent_ids"] = ["sbx-1"]
                        results.save()
                self.assertIs(raised.exception, original)
                raw = (self.root / "results.json").read_bytes()
                self.assertLessEqual(len(raw), e10.LIMIT)
                self.assertNotIn(b"discard-me", raw)
                self.assertFalse((self.root / "results.tmp").exists())
                data = json.loads(raw)
                self.assertEqual(data["result"], "FAIL")
                self.assertEqual(data["first_failure"], {"case": "first-sdk-loop", "error_type": interrupt.__name__})
                self.assertEqual(data["cases"]["first-sdk-loop"]["cache_state"], "cold")
                self.assertEqual(data["cases"]["first-sdk-loop"]["step"], "create")
                self.assertEqual(data["cases"]["operator-cleanup"]["result"], "PASS")
                self.assertEqual(data["cases"]["operator-cleanup"]["confirmed_absent_ids"], ["sbx-1"])
                self.assertEqual(data["counts"], {"PASS": 1, "FAIL": 1, "NOT_RUN": 93})
                self.assertNotIn("external_evidence", data)
                self.assertIn("external_evidence", results.data)

    def test_oversize_retry_records_interrupt_without_replacing_first_failure(self):
        results = e10.Results(self.root)
        with results.case("expiry"):
            raise e10.CheckFailed("failed first")
        row = results.data["cases"]["expiry"]
        row["later_attempts"] = [{"result": "PASS", "sample": "x" * e10.LIMIT}]
        with self.assertRaises(e10.RunInterrupted), results.case("expiry"):
            raise e10.RunInterrupted("discard-me")
        results.data["runner_failure"] = {"phase": "functional", "error_type": "RunInterrupted"}
        results.save()
        raw = (self.root / "results.json").read_bytes()
        self.assertLessEqual(len(raw), e10.LIMIT)
        data = json.loads(raw)
        self.assertEqual(data["first_failure"], {"case": "expiry", "error_type": "CheckFailed"})
        self.assertEqual(data["cases"]["expiry"]["reason"], "failed first")
        self.assertEqual(data["runner_failure"], results.data["runner_failure"])
        self.assertEqual(data["report_truncated"], {"case": "expiry", "error_type": "RunInterrupted",
                                                   "reason": "evidence report size limit"})
        self.assertNotIn("later_attempts", data["cases"]["expiry"])
        self.assertEqual(row["later_attempts"][-1]["error_type"], "RunInterrupted")
        self.assertNotIn(b"discard-me", raw)

    def test_interrupted_inventory_keeps_receipts_and_full_report_can_recover(self):
        results = e10.Results(self.root)
        dependencies = {"assessment": "matched_operator_receipts", "manifest_sha256": "a" * 64,
                        "install_sha256": "b" * 64}
        inventory = {"extra": "x" * e10.LIMIT}
        results.data["sdk_identity"] = {"dependencies": dependencies, "installed": inventory}
        with self.assertRaises(e10.RunInterrupted), results.case("expiry"):
            raise e10.RunInterrupted()
        report = self.root / "results.json"
        data = json.loads(report.read_bytes())
        self.assertEqual(data["sdk_identity"], {"dependencies": dependencies})
        self.assertEqual(data["report_truncated"]["error_type"], "RunInterrupted")
        self.assertEqual(data["cases"]["expiry"]["result"], "FAIL")
        inventory["extra"] = "1.0"
        results.save()
        recovered = json.loads(report.read_bytes())
        self.assertNotIn("report_truncated", recovered)
        self.assertEqual(recovered["sdk_identity"]["installed"], inventory)
        self.assertEqual(recovered["result"], "FAIL")

    def test_save_checks_the_final_size_before_replacing_a_report(self):
        results = e10.Results(self.root)
        results.save()
        prior = (self.root / "results.json").read_bytes()
        results.data["unexpected"] = "x" * e10.LIMIT
        with self.assertRaisesRegex(e10.CheckFailed, "report size limit"):
            results.save()
        self.assertEqual((self.root / "results.json").read_bytes(), prior)
        self.assertFalse((self.root / "results.tmp").exists())

    def test_case_details_cannot_override_verdict_timing_or_attempts(self):
        results = e10.Results(self.root)
        injected = dict(result="PASS", error_type="untrusted", reason="untrusted", elapsed_s=-1,
                        later_attempts=[{"result": "PASS"}], step="ttl")
        with patch.object(e10.time, "monotonic", side_effect=[10, 10.25]):
            with results.case("expiry") as details:
                details.update(injected)
                raise e10.CheckFailed("expiry failed")
        with results.case("expiry") as details:
            details.update(injected, result="FAIL")
        with results.case("preflight") as details:
            details.update(injected)
            raise RuntimeError("untrusted")
        body = (self.root / "results.json").read_text()
        self.assertNotIn("untrusted", body)
        data = json.loads(body)
        case = data["cases"]["expiry"]
        self.assertEqual(case["result"], "FAIL")
        self.assertEqual(case["error_type"], "CheckFailed")
        self.assertEqual(case["reason"], "expiry failed")
        self.assertEqual(case["elapsed_s"], .25)
        self.assertEqual(case["step"], "ttl")
        retry, = case["later_attempts"]
        self.assertEqual(retry["result"], "PASS")
        self.assertGreaterEqual(retry["elapsed_s"], 0)
        self.assertFalse({"error_type", "reason", "later_attempts"}.intersection(retry))
        self.assertEqual(data["cases"]["preflight"]["error_type"], "RuntimeError")
        self.assertNotIn("reason", data["cases"]["preflight"])
        self.assertEqual(data["first_failure"], {"case": "expiry", "error_type": "CheckFailed"})
        self.assertEqual(data["result"], "FAIL")
        self.assertEqual(data["counts"], {"PASS": 0, "FAIL": 2, "NOT_RUN": 93})
        self.assertEqual(data["coverage"]["T5"]["FAIL"], 1)

    def test_invalid_case_status_or_missing_case_cannot_publish(self):
        for bad in ("unknown", "", None, [], 1, True, {"result": "PASS"}):
            with self.subTest(bad=bad):
                results = e10.Results(self.root)
                results.data["cases"]["expiry"]["result"] = bad
                with self.assertRaisesRegex(e10.CheckFailed, "case status"):
                    results.save()
        results = e10.Results(self.root)
        del results.data["cases"]["preflight"]
        with self.assertRaisesRegex(e10.CheckFailed, "case set"):
            results.save()
        results = e10.Results(self.root)
        results.data["cases"]["direct-backend-bypass"]["result"] = "PASS"
        with self.assertRaisesRegex(e10.CheckFailed, "prohibited case status"):
            results.save()
        self.assertFalse((self.root / "results.json").exists())

    def test_runner_error_fails_even_when_no_case_failed(self):
        results = e10.Results(self.root)
        results.data["runner_failure"] = {"phase": "shim-setup", "error_type": "OSError"}
        results.save()
        self.assertEqual(results.data["result"], "FAIL")
        self.assertEqual(results.data["cases"]["preflight"]["result"], "NOT_RUN")

    def test_sdk_origin_and_same_version_source_mismatch(self):
        package = self.root / "e2b"
        package.mkdir()
        init = package / "__init__.py"
        init.write_text("# modified fixture")
        with patch.object(e10, "distribution", return_value=SimpleNamespace(locate_file=lambda _: package)), \
                patch.object(e10, "find_spec", return_value=SimpleNamespace(origin=str(init))) as locate:
            with self.assertRaisesRegex(AssertionError, "source mismatch"):
                e10.sdk_identity({})
            locate.return_value.origin = str(self.root / "other.py")
            with self.assertRaisesRegex(AssertionError, "shadowed"):
                e10.sdk_identity({})

    def test_results_keep_failures_incomplete_denominator_and_redact_errors(self):
        results = e10.Results(self.root)
        with results.case("lost-response-product-cleanup"):
            raise RuntimeError("secret-signed-url")
        with results.case("operator-cleanup"):
            pass
        body = (self.root / "results.json").read_text()
        self.assertNotIn("secret-signed-url", body)
        data = json.loads(body)
        self.assertEqual(data["result"], "FAIL")
        self.assertEqual(data["cases"]["lost-response-product-cleanup"]["result"], "FAIL")
        self.assertEqual(data["cases"]["operator-cleanup"]["result"], "PASS")
        self.assertEqual(data["cases"]["direct-backend-bypass"]["result"], "NOT_RUN")
        self.assertEqual(set(data["cases"]), set(e10.CASES))

    def lab(self):
        binary = self.root / "shim"
        binary.write_text("test")
        binary.chmod(0o700)
        receipt = self.root / "receipt"
        receipt.write_text("operator-observed")
        versions = {"opensandbox_commit": "a" * 40, "native_server_commit": "b" * 40,
                    "fast_sandbox_commit": "c" * 40, "envd_commit": "f32ee8a2a50052f32e3632ceb451111a98dd5104",
                    "envd_version": "0.8.0", "envd_sha256": "d" * 64, "template_digest": "e" * 64,
                    "host_kernel": "6.18.36", "firecracker_version": "1.12.0"}
        policy = self.root / "native-timeout.json"
        def write_limit(seconds):
            policy.write_text(json.dumps({"server_sha": versions["native_server_commit"], "config_mount": "/config.toml",
                                          "server.max_sandbox_timeout_seconds": {"present": seconds is not None,
                                                                                 "value_seconds": seconds}}))
        write_limit(None)
        spec = dict(native_url="http://127.0.0.1:18080/v1", shim_binary=str(binary), shim_sha256=e10.digest(binary),
                    native_template_id="tpl-a", default_user="ubuntu", context="kind-test", namespace="test",
                    cache_state="hot", cache_receipt=str(receipt), version_receipt=str(receipt), versions=versions,
                    runtime_nodes=["lab-control-plane"], timeout_max_seconds=3600, native_timeout_receipt=str(policy),
                    audit_files=[str(receipt)])
        system = patch.object(e10.sys, "platform", "linux")
        system.start()
        self.addCleanup(system.stop)
        for obj, attr, result in ((e10.platform, "machine", "x86_64"),
                                  (e10, "version", e10.SDK_VERSION), (e10.os, "access", True)):
            mock = patch.object(obj, attr, return_value=result)
            mock.start()
            self.addCleanup(mock.stop)
        return spec, write_limit

    def test_spec_validation_rejects_incomplete_versions_and_cache_mismatch(self):
        spec, write_limit = self.lab()
        versions, receipt = spec["versions"], spec["cache_receipt"]
        e10.preflight(spec, e10.Results(self.root))
        with self.assertRaisesRegex(AssertionError, "spec"):
            e10.preflight(dict(spec, external_receipt={}), e10.Results(self.root))
        write_limit(3600)
        result = e10.Results(self.root)
        e10.preflight(spec, result)
        self.assertEqual(result.data["timeout_policy"]["native_max_seconds"], 3600)
        for maximum, reason in ((299, "omitted"), (3599, "exceeds")):
            write_limit(maximum)
            with self.assertRaisesRegex(AssertionError, reason):
                e10.preflight(spec, e10.Results(self.root))
        write_limit(None)
        invalid = dict(spec, listen_ports={"adapter": 18084, "router": 18085}, tls={
            "api_url": "http://insecure.test/compat/e2b", "sandbox_url": "https://lab.test", "ca_file": str(receipt)})
        with self.assertRaises(AssertionError):
            e10.preflight(invalid, e10.Results(self.root))
        invalid["tls"]["api_url"] = "https://lab.test/compat/e2b/"
        with self.assertRaisesRegex(e10.CheckFailed, "ca_file"):
            e10.preflight(invalid, e10.Results(self.root))  # Text receipt is not a CA bundle.
        with patch.dict(os.environ, E10_EXPECTED_CACHE_STATE="cold"), self.assertRaises(AssertionError):
            e10.preflight(spec, e10.Results(self.root))
        del versions["native_server_commit"]
        with self.assertRaises(AssertionError):
            e10.preflight(spec, e10.Results(self.root))

    def test_missing_or_malformed_spec_fails_with_allowlisted_reason(self):
        spec, _ = self.lab()
        for key in spec:
            for value in ({k: v for k, v in spec.items() if k != key}, dict(spec, **{key: None})):
                results = e10.Results(self.root)
                with self.subTest(key=key, missing=key not in value):
                    with results.case("preflight"):
                        e10.preflight(value, results)
                    case = results.data["cases"]["preflight"]
                    self.assertEqual(case["result"], "FAIL")
                    self.assertIn(key, case.get("reason", ""))
        for invalid in ({}, dict(spec, tls=[]), dict(spec, runtime_nodes=[{}]), dict(spec, versions=[]),
                        dict(spec, external_receipts={"private-value": 12}), dict(spec, native_url="http://[")):
            with self.subTest(value=invalid):
                with self.assertRaises(e10.CheckFailed) as error:
                    e10.preflight(invalid, e10.Results(self.root))
                self.assertNotIn("private-value", str(error.exception))
        missing = self.root / "private-value"
        for key in ("cache_receipt", "version_receipt"):
            for path in (missing, self.root, self.root / "empty"):
                (self.root / "empty").touch()
                with self.subTest(key=key, path=path):
                    with self.assertRaisesRegex(e10.CheckFailed, key) as error:
                        e10.preflight(dict(spec, **{key: str(path)}), e10.Results(self.root))
                    self.assertNotIn("private-value", str(error.exception))

    def test_native_timeout_receipt_requires_nested_fields(self):
        spec, _ = self.lab()
        path = Path(spec["native_timeout_receipt"])
        good = json.loads(path.read_text())
        key = "server.max_sandbox_timeout_seconds"
        for value in (None, {}, {key: []}, dict(good, **{key: {"present": False}}),
                      dict(good, **{key: {"present": "private-value", "value_seconds": None}})):
            path.write_text(json.dumps(value))
            with self.subTest(value=value):
                with self.assertRaisesRegex(e10.CheckFailed, "timeout") as error:
                    e10.preflight(spec, e10.Results(self.root))
                self.assertNotIn("private-value", str(error.exception))

    def replace_during_parse(self, path):
        # Simulate a producer replacing the file once its bytes have been read.
        parse = json.loads
        original = path.read_bytes()
        def replace(data, *args, **kwargs):
            if data == original:
                path.write_text("{}")
            return parse(data, *args, **kwargs)
        return patch.object(e10.json, "loads", side_effect=replace)

    def test_run_spec_snapshot_rejects_duplicate_keys_and_preserves_interrupts(self):
        path = self.root / "spec.json"
        results = e10.Results(self.root)
        path.write_text('  {"a": 1}\n')
        expected = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.replace_during_parse(path):
            self.assertEqual(e10.load_json(path, results=results), {"a": 1})
        self.assertEqual(results.data["spec_sha256"], expected)
        for raw in ('{"a":{"private":1,"private":2}}', ' ' * (e10.LIMIT + 1), '{'):
            path.write_text(raw)
            with self.subTest(length=len(raw)):
                with self.assertRaisesRegex(e10.CheckFailed, "run spec") as error:
                    e10.load_json(path)
                self.assertNotIn("private", str(error.exception))
        with patch.object(Path, "open", side_effect=e10.RunInterrupted()):
            for read in (e10.load_json, e10.digest):
                with self.assertRaises(e10.RunInterrupted):
                    read(path)

    def test_timeout_digest_identifies_the_parsed_bytes(self):
        spec, _ = self.lab()
        path = Path(spec["native_timeout_receipt"])
        expected = hashlib.sha256(path.read_bytes()).hexdigest()
        results = e10.Results(self.root)
        with self.replace_during_parse(path):
            e10.preflight(spec, results)
        self.assertEqual(path.read_text(), "{}")
        self.assertEqual(results.data["timeout_policy"]["receipt_sha256"], expected)

    def test_native_url_never_accepts_remote_embedded_credentials_or_queries(self):
        for url in ["http://example.test/v1", "http://127.0.0.1:80/v1?secret=x", "http://u:p@127.0.0.1:80/v1",
                    "http://127.0.0.1:80/v1#fragment", "http://127.0.0.1:80/other"]:
            with self.subTest(url=url), self.assertRaises(AssertionError):
                e10.loopback_url(url)

    def test_native_and_tls_urls_reject_ambiguous_paths_and_whitespace(self):
        spec, _ = self.lab()
        base = spec["native_url"]
        self.assertEqual(e10.loopback_url(base + "/"), base)
        for bad in ("\n", "\r", "\t", " ", "\x00", "\x1f", "\x7f", "\u00a0"):
            for raw in (bad + base, base + bad, base.replace("127", "1" + bad + "27")):
                with self.subTest(raw=raw), self.assertRaisesRegex(e10.CheckFailed, "URL"):
                    e10.loopback_url(raw)
        for raw in (base + "//", base + "?", base + "#", base.replace("://", "://@")):
            with self.subTest(raw=raw), self.assertRaises(e10.CheckFailed):
                e10.loopback_url(raw)
        tls = dict(api_url="https://lab.test/compat/e2b", sandbox_url="https://lab.test",
                   ca_file=spec["cache_receipt"])
        spec["listen_ports"] = {"adapter": 18084, "router": 18085}
        with patch.object(e10.ssl, "create_default_context") as load_ca:
            for key in ("api_url", "sandbox_url"):
                for suffix in ("\n", "\t", " ", "//", "#", "?"):
                    bad = dict(tls, **{key: tls[key] + suffix})
                    with self.subTest(key=key, suffix=suffix), self.assertRaises(e10.CheckFailed):
                        e10.preflight(dict(spec, tls=bad), e10.Results(self.root))
            load_ca.assert_not_called()

    def test_first_failure_survives_later_attempt_and_cleanup(self):
        results = e10.Results(self.root)
        with results.case("sdk-delete"):
            raise RuntimeError("secret-not-for-output")
        with results.case("sdk-delete"):
            pass
        self.assertEqual(results.data["cases"]["sdk-delete"]["result"], "FAIL")
        self.assertEqual(results.data["first_failure"]["case"], "sdk-delete")
        self.assertNotIn("secret-not-for-output", (self.root / "results.json").read_text())
        with self.assertRaises(AssertionError), results.case("direct-backend-bypass"):
            self.fail("prohibited case must not execute")

    def test_external_receipts_are_case_bound_and_never_import_pass(self):
        results = e10.Results(self.root)
        case = "native-create-response-loss"
        row = dict(elapsed_s=0, event="forwarded-create", http=202, id="sandbox-a",
                   uid="00000000-0000-0000-0000-000000000001", count=1)
        receipt = dict(schema="e10a-external-v1", case=case, run=results.data["run"], shim_sha256="a"*64,
                       process_mode="separate", observations=[row, dict(row, elapsed_s=1, event="response-dropped"),
                                                            dict(row, elapsed_s=61, event="runtime-released", http=200)])
        path = self.root / "external.json"
        spec = dict(shim_sha256="a"*64, external_receipts={case: str(path)})
        with patch.object(e10.time, "sleep", side_effect=lambda _: path.write_text(json.dumps(receipt))) as wait:
            e10.external_receipts(spec, results)
        wait.assert_called_once()
        path.unlink()
        with patch.object(e10.time, "monotonic", side_effect=[0, 31]), self.assertRaisesRegex(AssertionError, "deadline"):
            e10.external_receipts(spec, results)
        self.assertEqual(results.data["cases"][case]["result"], "NOT_RUN")
        self.assertIn(case, results.data["external_evidence"])
        for invalid in (dict(receipt, result="PASS"), dict(receipt, run="old-run"),
                        dict(receipt, observations=[dict(row, count=2)])):
            path.write_text(json.dumps(invalid))
            with self.assertRaises(AssertionError):
                e10.external_receipts(spec, results)

    def external(self, events, codes):
        case = {"forwarded-create": "native-create-response-loss", "forwarded-delete": "native-delete-response-loss",
                "observer-unavailable": "observer-failure"}[events[0]]
        results = e10.Results(self.root)
        path = self.root / "events.json"
        spec = dict(shim_sha256="a"*64, external_receipts={case: str(path)})
        rows = [dict(event=event, elapsed_s=i, http=code, count=1, id="sandbox-a",
                     uid="00000000-0000-0000-0000-000000000001") for i, (event, code) in enumerate(zip(events, codes))]
        receipt = dict(schema="e10a-external-v1", case=case, run=results.data["run"], shim_sha256=spec["shim_sha256"],
                       process_mode="separate", observations=rows)
        path.write_text(json.dumps(receipt))
        return results, spec, path, receipt

    def test_receipt_identity_sequence_status_and_snapshot(self):
        inputs = [(("forwarded-create", "response-dropped", "runtime-released"), (202, 202, 200)),
                  (("forwarded-delete", "response-dropped", "runtime-released"), (204, 204, 404)),
                  (("observer-unavailable", "route-rejected", "observer-recovered"), (503, 503, 200))]
        for events, codes in inputs:
            results, spec, path, receipt = self.external(events, codes)
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            with self.replace_during_parse(path):
                e10.external_receipts(spec, results)
            case = receipt["case"]
            with self.subTest(case=case, snapshot=True):
                self.assertEqual(path.read_text(), "{}")
                self.assertEqual(results.data["external_evidence"][case]["sha256"], expected)
                self.assertEqual(results.data["cases"][case]["result"], "NOT_RUN")
            first, middle, last = receipt["observations"]
            for rows in ([dict(first, event=last["event"]), middle, dict(last, event=first["event"])],
                         [dict(last, elapsed_s=0), dict(first, elapsed_s=1), dict(middle, elapsed_s=2)],
                         [first, middle], [first, last, last], [first, middle, last, dict(middle, elapsed_s=3)],
                         [first, dict(middle, id="sandbox-b"), last], [first, dict(middle, http=201), last],
                         [dict(first, count=True), middle, last], [first, dict(middle, elapsed_s=False), last],
                         [first, middle, dict(last, uid="00000000-0000-0000-0000-000000000002")],
                         [dict(first, http=204 if codes[0] == 202 else 202), middle, last],
                         [first, middle, dict(last, http=503)], [first, dict(middle, event=[]), last],
                         [dict(first, elapsed_s=-.5), middle, last], [first, None, last]):
                path.write_text(json.dumps(dict(receipt, observations=rows)))
                with self.subTest(case=case, rows=rows), self.assertRaises(e10.CheckFailed):
                    e10.external_receipts(spec, results)

    def test_each_row_represents_one_event_including_drops_and_read_observations(self):
        inputs = [(("forwarded-create", "response-dropped", "runtime-released"), (202, 202, 200)),
                  (("forwarded-delete", "response-dropped", "runtime-released"), (204, 204, 404)),
                  (("observer-unavailable", "route-rejected", "observer-recovered"), (503, 503, 200))]
        for events, codes in inputs:
            results, spec, path, receipt = self.external(events, codes)
            rows = receipt["observations"]
            for row in rows:
                for count in (0, 2, 100, True):
                    with self.subTest(event=row["event"], count=count):
                        row["count"] = count
                        path.write_text(json.dumps(receipt))
                        with self.assertRaises(e10.CheckFailed):
                            e10.external_receipts(spec, results)
                        self.assertNotIn("external_evidence", results.data)
                row["count"] = 1
            rows.append(dict(rows[-1], elapsed_s=3))
            path.write_text(json.dumps(receipt))
            e10.external_receipts(spec, results)
            self.assertEqual(results.data["external_evidence"][receipt["case"]]["events"], rows)
            self.assertEqual(results.data["cases"][receipt["case"]]["result"], "NOT_RUN")

    def test_replay_and_partial_batch_are_rejected(self):
        results, spec, path, receipt = self.external(
            ("forwarded-create", "response-dropped", "runtime-released"), (202, 202, 404))
        first, middle, last = receipt["observations"]
        for rows in ([first, first, middle, last], [first, middle, middle, last],
                     [dict(first, count=0), middle, last], [dict(first, count=2), middle, last]):
            path.write_text(json.dumps(dict(receipt, observations=rows)))
            with self.subTest(rows=rows), self.assertRaises(e10.CheckFailed):
                e10.external_receipts(spec, results)
        path.write_text(json.dumps(receipt))
        malformed = self.root / "other.json"
        malformed.write_text("{}")
        spec["external_receipts"]["observer-failure"] = str(malformed)
        with self.assertRaisesRegex(e10.CheckFailed, "missing external receipt field"):
            e10.external_receipts(spec, results)
        self.assertNotIn("external_evidence", results.data)

    def test_run_interrupt_is_saved_and_propagated(self):
        for interrupt in (e10.RunInterrupted, KeyboardInterrupt, SystemExit):
            with self.subTest(interrupt=interrupt):
                results = e10.Results(self.root)
                with self.assertRaises(interrupt), results.case("first-sdk-loop") as detail:
                    detail.update(result="PASS", error_type="hidden")
                    raise interrupt("stop")
                case = results.data["cases"]["first-sdk-loop"]
                self.assertEqual(case["result"], "FAIL")
                self.assertEqual(case["error_type"], interrupt.__name__)
