#!/usr/bin/env python3
# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Offline checks only. No VM, Docker daemon, SDK or cluster required."""
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

h = runpy.run_path(str(Path(__file__).with_name("hosted.py")))


def pool(template="tpl-x", **changes):
    row = {"image": template, "cachedFastlets": 1, "desiredFastlets": 1, "observedGeneration": 4, **changes}
    return {"spec": {"warmImages": [template]}, "metadata": {"generation": 4}, "status": {"warmImages": [row]}}


class HostedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        with patch.dict(os.environ, GITHUB_SHA="3" * 40):
            self.lab = h["Lab"](Path(temp.name), "hot")
        self.lab.root.mkdir()
        self.lab.public.mkdir()
        self.lab.template_id = "tpl-x"
        self.lab.digest = "a" * 64
        self.key = hashlib.sha256(self.lab.template_id.encode()).hexdigest()
        self.manifest = f"{self.lab.digest}  images/{self.key}/manifest.json\n".encode()

    def test_exact_event_scope(self):
        env = dict(GITHUB_ACTIONS="true", GITHUB_ACTOR="hpliStartAgain", GITHUB_TRIGGERING_ACTOR="hpliStartAgain",
                   HOSTED_RUNNER="github-hosted", GITHUB_EVENT_NAME="push",
                   GITHUB_REPOSITORY="hpliStartAgain/OpenSandbox", GITHUB_SHA="f" * 40, RUNNER_TEMP="/tmp",
                   GITHUB_REF="refs/heads/ci/osep0027-e10d-hosted-kvm")
        with patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64"), \
                patch("platform.python_version", return_value="3.12.16"):
            for event in ("push", "workflow_dispatch"):
                env["GITHUB_EVENT_NAME"] = event
                h["check_hosted"](env)
                for key, value in (("HOSTED_RUNNER", "self-hosted"), ("GITHUB_EVENT_NAME", "pull_request"),
                                   ("GITHUB_ACTOR", "other"), ("GITHUB_TRIGGERING_ACTOR", "other"),
                                   ("GITHUB_REF", "refs/heads/main"), ("GITHUB_EVENT_NAME", "pull_request_target"),
                                   ("GITHUB_REPOSITORY", "opensandbox-group/OpenSandbox"),
                                   ("GITHUB_SHA", "main"), ("RUNNER_TEMP", ".")):
                    with self.subTest(event=event, key=key, value=value), self.assertRaises(ValueError):
                        h["check_hosted"]({**env, key: value})

    def test_workflow_has_no_public_pr_or_secret_input(self):
        path = Path(__file__).resolve().parents[2] / "workflows/e2b-hosted-kvm.yml"
        text = path.read_text()
        self.assertIn("branches: [ci/osep0027-e10d-hosted-kvm]", text)
        self.assertIn("cache: [hot, cold]", text)
        self.assertIn("fail-fast: false", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("contents: read", text)
        self.assertNotRegex(text, r"pull_request|secrets\.|self-hosted|: write|osep0027-private")
        self.assertEqual(text.count("if: always()"), 2)
        for line in text.splitlines():
            if "uses: " in line:
                self.assertRegex(line, r"@[0-9a-f]{40} ")

    def test_manual_entry_is_isolated(self):
        workflows = Path(__file__).resolve().parents[2] / "workflows"
        child = (workflows / "e2b-hosted-kvm.yml").read_text()
        self.assertIn("  workflow_call:\n  push:", child)
        parent = (workflows / "fast-sandbox-test.yml").read_text()
        caller, rest = parent.split("  hosted-e2b:\n")[1].split("  changes:\n")
        self.assertIn("uses: ./.github/workflows/e2b-hosted-kvm.yml", caller)
        self.assertIn("permissions:\n      contents: read", caller)
        self.assertNotRegex(caller, r"secrets|inputs|with:|: write")
        for key, value in (("event_name", "workflow_dispatch"), ("repository", "hpliStartAgain/OpenSandbox"),
                           ("ref", "refs/heads/ci/osep0027-e10d-hosted-kvm")):
            self.assertIn(f"github.{key} == '{value}'", caller)
            self.assertIn(f"github.{key} != '{value}'", rest.split("    uses:", 1)[0])
        self.assertEqual(rest.count("needs: changes"), 2)
        for workflow in (caller, child):
            for key in ("actor", "triggering_actor"):
                self.assertIn(f"github.{key} == 'hpliStartAgain'", workflow)

    def test_guest_save_requires_verified_config_and_tag(self):
        path = self.lab.root / "guest.tar"
        digest = "sha256:" + hashlib.sha256(b"fixture").hexdigest()
        for tag, config in (("osep0027-guest:verified", b"fixture"), ("wrong", b"fixture"),
                            ("osep0027-guest:verified", b"changed")):
            index = json.dumps([{"RepoTags": [tag], "Config": "config"}]).encode()
            with tarfile.open(path, "w") as archive:
                for name, data in (("manifest.json", index), ("config", config)):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
            if tag == "wrong" or config != b"fixture":
                with self.assertRaises(ValueError):
                    h["verify_guest_tar"](path, digest)
            else:
                self.assertEqual(h["verify_guest_tar"](path, digest), digest)

    def test_render_rejects_drift(self):
        with self.assertRaises(ValueError):
            h["lab_script"]("anything except the reviewed harness")

    def test_only_fastlet_requests_one_cpu(self):
        path = self.lab.root / "pool.yaml"
        fastlet = '      - name: fastlet\n        image: "@FASTLET_IMAGE@"\n'
        rest = '      - name: egress\n        image: "@EGRESS_IMAGE@"\n  sandboxResources:\n    cpu: "1"\n'
        path.write_text(fastlet + rest)
        with self.assertRaises(ValueError):
            h["configure_pool"](path)
        with patch.dict(h["configure_pool"].__globals__, POOL_SOURCE=h["sha"](path)):
            h["configure_pool"](path)
            self.assertEqual(path.read_text(), fastlet + '        resources:\n          requests:\n            cpu: "1"\n' + rest)
            with self.assertRaises(ValueError):
                h["configure_pool"](path)
        (self.lab.root / "api").write_text("fixture")
        self.assertEqual(self.lab.stack_env()["MAX_SANDBOXES_PER_POD"], "4")

    def test_pool_failure_counts_only(self):
        def pod(reason):
            return {"status": {"conditions": [{"type": "PodScheduled", "status": "False",
                                               "reason": "Unschedulable", "message": reason}]}}

        pods = [pod("private: Insufficient cpu"), pod("Insufficient memory"),
                {"status": {"conditions": [{"type": "Ready", "status": "True"}]}}]
        self.lab.kube = Mock(return_value=json.dumps({"items": pods}))
        self.lab.observe_pool_failure()
        self.assertEqual(self.lab.report["pool_observation"],
                         {"pods": 3, "ready": 1, "unschedulable": 2, "insufficient_cpu": 1})
        self.assertNotIn("private", json.dumps(self.lab.report))

    def test_missing_pool_evidence_preserves_failure(self):
        self.lab.report.update(failure="stack", stack_stage=21)
        before = self.lab.report.copy()
        for reply in (OSError("private"), b"{}", b"invalid"):
            self.lab.kube = Mock(side_effect=[reply])
            self.lab.observe_pool_failure()
            self.assertEqual(self.lab.report, before)

    def test_generation_and_exact_preheat_count(self):
        self.assertTrue(h["warm"](pool(), "tpl-x"))
        for example in [pool("tpl-y"), pool(cachedFastlets=0), pool(desiredFastlets=2),
                        pool(observedGeneration=3), pool(pullingFastlets=1), pool(failedFastlets=1)]:
            self.assertFalse(h["warm"](example, "tpl-x"))
        duplicate = pool()
        duplicate["status"]["warmImages"] *= 2
        self.assertFalse(h["warm"](duplicate, "tpl-x"))

    def test_hot_needs_pool_and_node(self):
        self.lab.pool = Mock(return_value=pool())
        self.lab.execute = Mock(return_value=b"absent\n")
        with self.assertRaises(ValueError):
            self.lab.cache()
        for output in (self.manifest.replace(b"a" * 64, b"d" * 64),
                       self.manifest.replace(self.key.encode(), b"e" * 64)):
            self.lab.execute.return_value = output
            with self.assertRaises(ValueError):
                self.lab.cache()
        self.lab.execute.return_value = self.manifest
        proof = self.lab.cache()
        self.assertTrue(proof["prewarmed"])
        self.assertEqual(proof["key_sha256"], self.key)
        self.assertEqual(proof["manifest"], self.lab.digest)

    def test_node_pool_lookup_and_server_read_use_separate_namespaces(self):
        labels = {"sandbox.fast.io/kvm": "true", "fast-sandbox.io/firecracker-node": "true"}
        nodes = {"items": [{"metadata": {"name": h["NODE"], "labels": labels}}]}
        image = b"sha256:" + b"a" * 64
        for step in ("pool-uid", "server-config"):
            with self.subTest(step=step):
                self.lab.execute = Mock(side_effect=[0, b"xfs", b"Firecracker v1.16.1", image, image])
                replies = [json.dumps(nodes)]
                if step == "server-config":
                    replies.append(b"11111111-1111-4111-8111-111111111111")
                self.lab.kube = Mock(side_effect=[*replies, OSError("private")])
                with self.assertRaises(OSError):
                    self.lab.node()
                self.assertEqual(self.lab.report["node_failure_step"], step)
                self.lab.kube.assert_any_call("-n", "opensandbox-dataplane", "get", "sandboxpools.sandbox.fast.io",
                                              h["POOL"], "-o", "jsonpath={.metadata.uid}")
                if step == "server-config":
                    self.lab.kube.assert_called_with("-n", "opensandbox-system", "exec", "deploy/opensandbox-server",
                                                     "--", "cat", "/etc/opensandbox/config.toml")

    def test_prewarm_reads_and_patches_the_same_dataplane_pool(self):
        self.lab.uid = "original"
        before = {"metadata": {"uid": self.lab.uid, "resourceVersion": "42"}, "spec": {}}
        after = pool()
        after["metadata"]["uid"] = self.lab.uid
        self.lab.kube = Mock(side_effect=[json.dumps(before), b"", json.dumps(after)])
        self.lab.recipe = Mock(return_value={"template_id": "tpl-x", "artifact_digest": self.lab.digest,
                                             "restores": "PASS"})
        self.lab.template()
        calls = [c.args[:5] for c in self.lab.kube.call_args_list]
        self.assertEqual(calls, [("-n", "opensandbox-dataplane", verb, "sandboxpools.sandbox.fast.io", h["POOL"])
                                 for verb in ("get", "patch", "get")])
        self.lab.uid = "different"
        self.lab.kube = Mock(return_value=json.dumps(after))
        with self.assertRaises(ValueError):
            self.lab.pool()

    def test_cold_needs_empty_fresh_pool_and_absent_cache(self):
        self.lab.mode = "cold"
        self.lab.pool = Mock(return_value=pool())
        self.lab.execute = Mock(return_value=b"absent")
        self.lab.kube = Mock(return_value=b'{"items":[]}')
        with self.assertRaises(ValueError):
            self.lab.cache()
        self.lab.pool.return_value = {"metadata": {"generation": 1}, "spec": {}, "status": {}}
        self.assertFalse(self.lab.cache()["prewarmed"])
        self.lab.pool.return_value["metadata"]["generation"] = 2
        with self.assertRaises(ValueError):
            self.lab.cache()
        self.lab.pool.return_value["metadata"]["generation"] = 1
        self.lab.execute.return_value = self.manifest
        with self.assertRaises(ValueError):
            self.lab.cache()
        self.lab.execute.side_effect = OSError()
        with self.assertRaises(OSError):
            self.lab.cache()
        self.lab.kube.return_value = b'{"items":[{}]}'
        with self.assertRaises(ValueError):
            self.lab.cache()

    def test_post_verifier_cache_must_match(self):
        self.lab.cache_proof = {"key_sha256": self.key}
        self.lab.report["first-sdk-loop"] = "PASS"
        for mode in ("hot", "cold"):
            self.lab.mode = mode
            self.lab.execute = Mock(return_value=self.manifest)
            self.lab.post_cache()
            self.assertEqual(self.lab.report["steps"]["post_cache"], "PASS")
            for output in (b"absent", self.manifest.replace(b"a" * 64, b"0" * 64)):
                self.lab.execute.return_value = output
                with self.assertRaises(ValueError):
                    self.lab.post_cache()
                self.assertEqual(self.lab.report["steps"]["post_cache"], "FAIL")
        self.lab.report["first-sdk-loop"] = "FAIL"
        self.lab.execute.return_value = b"absent"
        self.lab.post_cache()
        self.assertEqual(self.lab.report["cache_after_verifier"]["manifest"], "absent")
        self.assertEqual(self.lab.report["first-sdk-loop"], "FAIL")

    def test_cold_never_starts_a_restore_before_sdk(self):
        self.lab.mode = "cold"
        self.lab.recipe = Mock(return_value={"template_id": "tpl-x", "artifact_digest": self.lab.digest})
        self.lab.template()
        self.lab.recipe.assert_called_once_with("--build-only")
        self.assertEqual(self.lab.report["steps"]["restores"], "NOT_RUN")

    def test_hot_validates_both_restores(self):
        self.lab.pool = Mock(side_effect=[{"spec": {}, "metadata": {"resourceVersion": "3"}}, pool()])
        self.lab.kube = Mock()
        self.lab.recipe = Mock(return_value={"template_id": "tpl-x", "artifact_digest": self.lab.digest,
                                            "restores": "FAIL"})
        with self.assertRaises(ValueError):
            self.lab.template()
        self.lab.recipe.assert_called_with("--existing-template", "tpl-x", "--restore-mode", "warm")
        self.assertEqual(self.lab.report["steps"]["restores"], "FAIL")

    def test_cache_drift_aborts_allocation(self):
        self.lab.cache_proof = {"generation": 7}
        self.lab.cache = Mock(return_value={"generation": 8})
        self.lab.execute = Mock()
        with self.assertRaises(ValueError):
            self.lab.verify()
        self.lab.execute.assert_not_called()

    def test_prepare_writes_the_explicit_trailing_prefix_for_each_cache_mode(self):
        self.lab.config.write_text("[server]\n")
        (self.lab.root / "e2b-lab").write_text("fixture")
        self.lab.report["firecracker"] = "Firecracker v1.16.1"

        def install(*args, **kwargs):
            self.assertEqual(args[3], "prepare")
            path = Path(args[args.index("--spec") + 1])
            spec = json.loads(path.read_bytes())
            self.assertEqual(spec["compat_prefix"], "/compat/e2b/")
            self.assertEqual(spec["cache_state"], self.lab.mode)
            self.assertEqual(kwargs["extra"]["E10_EXPECTED_CACHE_STATE"], self.lab.mode)
            self.assertEqual(args[args.index("--spec-sha256") + 1], h["sha"](path))
            self.assertNotIn("sdk_request_timeout_s", spec)
            self.assertNotIn("remaining_lifetime_at_create_return_lower_s", spec)

        self.lab.execute = Mock(side_effect=install)
        for mode in ("hot", "cold"):
            with self.subTest(mode=mode):
                self.lab.mode = mode
                self.lab.cache = Mock(return_value={"state": mode})
                self.lab.prepare()
                report = json.loads(self.lab.output.read_bytes())
                self.assertEqual(report["compat_prefix"], "/compat/e2b/")
                self.assertNotIn("first_sdk_loop", report)

    def setup_probe(self):
        self.lab.kvm_device = 12
        self.lab.cache_proof = {"generation": 1}
        self.lab.cache = Mock(return_value=self.lab.cache_proof)
        self.lab.execute = Mock(return_value=0)
        self.device = Mock(st_mode=stat.S_IFCHR | 0o660, st_rdev=12, st_dev=1, st_ino=42)
        def replace(target, **kwargs):
            context = patch(target, **kwargs)
            self.addCleanup(context.stop)
            return context.start()
        replace("time.sleep")
        self.access = replace("os.access", return_value=True)
        self.lstat = replace("os.lstat", return_value=self.device)
        self.open = replace("os.open", return_value=23)
        self.close = replace("os.close")
        self.fstat = replace("os.fstat", return_value=self.device)
        self.ioctl = replace("fcntl.ioctl", return_value=12)

    def test_vm_event_can_drop_access_before_the_sdk(self):
        self.setup_probe()
        self.access.side_effect = [True, False, False, True, True]
        self.ioctl.side_effect = [12, 24, 12]
        self.lab.probe_kvm()
        self.lab.probe_kvm(before_sdk=True)
        self.assertEqual([c.args[1] for c in self.ioctl.call_args_list], [0xAE00, 0xAE01, 0xAE00])
        self.assertEqual([c.args[0] for c in self.close.call_args_list], [24, 23, 23])
        self.assertEqual([c.args for c in self.lab.execute.call_args_list], [
            ("udevadm", "settle", "--timeout=10"),
            ("udevadm", "settle", "--timeout=10"),
            ("sudo", "-n", "setfacl", "--no-mask", "-m", f"u:{os.getuid()}:rw", "/dev/kvm"),
        ])
        report = self.lab.report
        self.assertTrue(report["kvm_create_vm"])
        self.assertFalse(report["kvm_access_after_vm"])
        self.assertFalse(report["sdk_kvm_access_before_acl"])
        self.assertTrue(report["sdk_kvm_open"])
        self.assertNotIn("sdk_kvm_create_vm", report)
        self.assertNotIn("kvm_failure_step", report)

    def test_settle_is_only_an_observation(self):
        self.setup_probe()
        self.lab.execute.return_value = 1
        self.lab.probe_kvm(before_sdk=True)
        self.assertFalse(self.lab.report["sdk_kvm_settled"])
        self.lab.execute.assert_called_once_with("udevadm", "settle", "--timeout=10", seconds=15, check=False)
        self.ioctl.assert_called_once_with(23, 0xAE00, 0)

    def assert_probe_stops(self, step):
        with self.assertRaises((ValueError, OSError)):
            self.lab.verify()
        self.assertEqual(self.lab.report["kvm_failure_step"], step)
        self.assertEqual(self.lab.report["steps"]["kvm_recheck"], "FAIL")
        self.assertEqual(self.lab.report["steps"]["sdk"], "NOT_RUN")
        self.assertNotIn("verifier_exit", self.lab.report)

    def test_sdk_probe_rejects_device_changes_before_grant(self):
        self.setup_probe()
        self.access.return_value = False
        for kind, number in ((stat.S_IFCHR, 13), (stat.S_IFLNK, 12), (stat.S_IFREG, 12)):
            self.lstat.return_value = Mock(st_mode=kind, st_rdev=number)
            self.assert_probe_stops("identity")
        self.assertTrue(all(c.args[0] == "udevadm" for c in self.lab.execute.call_args_list))
        self.open.assert_not_called()

    def test_sdk_probe_rejects_ineffective_or_expanded_access(self):
        self.setup_probe()
        self.access.return_value = False
        self.lab.execute.side_effect = [0, OSError("private")]
        self.assert_probe_stops("grant")
        self.lab.execute.side_effect = None
        self.assert_probe_stops("grant-ineffective")
        self.access.side_effect = [False, True]
        self.lstat.side_effect = [self.device, Mock(st_mode=stat.S_IFCHR | 0o666, st_rdev=12, st_dev=1, st_ino=42)]
        self.assert_probe_stops("mode-changed")
        self.open.assert_not_called()

    def test_sdk_probe_stops_on_open_or_version_failure(self):
        self.setup_probe()
        self.open.side_effect = PermissionError("private")
        self.assert_probe_stops("open")
        self.open.side_effect = None
        self.ioctl.return_value = 11
        self.assert_probe_stops("api-version")
        self.close.assert_called_once_with(23)
        self.ioctl.return_value = 12
        self.access.side_effect = [True, False]
        self.assert_probe_stops("recheck")
        self.assertNotIn("private", json.dumps(self.lab.report))

    def test_failure_labels_are_allowlisted(self):
        label = h["failure_label"]
        self.assertEqual(label({"reason": "accessible KVM required"}), "kvm-access")
        self.assertEqual(label({"reason": "pinned SDK required"}), "sdk-version")
        self.assertEqual(label({"reason": "SDK source mismatch"}), "sdk-source")
        self.assertEqual(label({"reason": "listener readiness timeout"}), "listener-timeout")
        self.assertEqual(label({"reason": "shim exited"}), "shim-exit")
        self.assertEqual(label({"reason": "raw create status"}), "raw-create-status")
        for value in ("accessible KVM required: private", None, [], {"private": 1}):
            self.assertEqual(label({"reason": value}), "other")

    def test_raw_create_failure_diagnostics_allowlist_http_and_error_type(self):
        for name in ("raw-default", "raw-sixty"):
            for status in (100, 503, 599):
                with self.subTest(name=name, status=status):
                    row = {"result": "FAIL", "http": status, "error_type": "CheckFailed", "reason": "raw create status",
                           "body": "private", "headers": {"private": "private"}, "sandbox_id": "private"}
                    self.assertEqual(h["verifier_diagnostics"]({"cases": {name: row}}), {
                        name: {"http": status, "error_type": "CheckFailed", "check": "raw-create-status"}})
            for status in (None, True, 503.0, "503 private", 99, 600, float("nan"), float("inf"), 10 ** 400, {}):
                row = {"result": "FAIL", "http": status, "error_type": "private", "reason": "raw create status private"}
                self.assertEqual(h["verifier_diagnostics"]({"cases": {name: row}}), {
                    name: {"error_type": "other", "check": "other"}})
            for result in ("PASS", "NOT_RUN", None):
                self.assertEqual(h["verifier_diagnostics"]({"cases": {name: {"result": result, "http": 503}}}), {})

    def test_first_loop_release_timings_require_finite_bounded_numbers(self):
        keys = ("first_observation_after_trigger_s", "confirmed_release_after_trigger_s")
        for value in (0, .125, 1200):
            row = dict.fromkeys(keys, value)
            row.update(cr_uid="private", runtime_node="private")
            self.assertEqual(h["first_details"](row), dict.fromkeys(keys, value))
        for value in (None, True, "private", {}, [], -1, 1200.001, float("nan"), float("inf"), 10 ** 400):
            self.assertEqual(h["first_details"](dict.fromkeys(keys, value)), {})

    def test_first_loop_budget_and_remaining_lifetime_are_source_measurements(self):
        for budget in (60, 190):
            row = {"sdk_request_timeout_s": budget, "requested_lifetime_s": 300,
                   "remaining_lifetime_at_create_return_lower_s": 117.123,
                   "remaining_lifetime_at_create_return_upper_s": 118.125,
                   "native_clock_sample_after_create_s": .05,
                   "remaining_lifetime_estimate_reason": "estimated_from_later_native_read",
                   "create_returned_wall_s": 1_000_000, "create_returned_monotonic_s": 200,
                   "expires_at": "private", "sandbox_id": "private", "body": "private"}
            expected = {key: value for key, value in row.items() if key not in {
                "create_returned_wall_s", "create_returned_monotonic_s", "expires_at", "sandbox_id", "body"}}
            self.assertEqual(h["first_details"](row), expected)
        missing = {"remaining_lifetime_estimate_reason": "native_date_unavailable",
                   "remaining_lifetime_at_create_return_lower_s": None,
                   "remaining_lifetime_at_create_return_upper_s": None}
        self.assertEqual(h["first_details"](missing), missing)
        self.assertEqual(h["first_details"]({}), {})

    def test_first_loop_remaining_lifetime_rejects_invalid_pairs_and_private_times(self):
        lower_key, upper_key = "remaining_lifetime_at_create_return_lower_s", "remaining_lifetime_at_create_return_upper_s"
        for bad in (True, "private", {}, [], float("nan"), float("inf"), 10 ** 400, -1, 3601):
            row = {lower_key: bad, upper_key: bad, "sdk_request_timeout_s": bad, "requested_lifetime_s": bad,
                   "native_clock_sample_after_create_s": bad, "create_returned_wall_s": "private",
                   "remaining_lifetime_estimate_reason": "estimated_from_later_native_read"}
            self.assertEqual(h["first_details"](row), {
                "remaining_lifetime_estimate_reason": "estimated_from_later_native_read"})
        for row in ({lower_key: 5, upper_key: 4}, {lower_key: None, upper_key: 1}, {lower_key: 1},
                    {lower_key: 1, upper_key: 2, "remaining_lifetime_estimate_reason": "private"}):
            observed = h["first_details"](row)
            self.assertNotIn(lower_key, observed)
            self.assertNotIn(upper_key, observed)
            self.assertNotIn("private", json.dumps(observed))
        for bad in (True, "private", float("nan"), float("inf"), 10 ** 400, -1, 901):
            row = {lower_key: 1, upper_key: 2, "remaining_lifetime_estimate_reason": "estimated_from_later_native_read",
                   "native_clock_sample_after_create_s": bad}
            self.assertNotIn("native_clock_sample_after_create_s", h["first_details"](row))

    def test_native_observer_failure_labels(self):
        for reason, expected in [
            ("HTTP body limit", "http-body-limit"),
            ("native allocation missing", "native-missing"),
            ("native ownership mismatch", "native-owner"),
            ("native case mismatch", "native-case"),
            ("native allocation not Running", "native-state"),
            ("CR UID format", "cr-uid"),
            ("native CR missing", "cr-missing"),
            ("native interval observation", "native-interval"),
            ("unclamped native interval", "native-ttl"),
            ("runtime UID required", "runtime-uid"),
            ("unconfigured runtime node", "runtime-node"),
            ("exactly one node must contain both running UID paths", "runtime-location"),
            ("VMM identity", "vmm-identity"),
            ("native observation failed", "native-observation"),
        ]:
            with self.subTest(reason=reason):
                self.assertEqual(h["failure_label"]({"reason": reason}), expected)
                self.assertEqual(h["failure_label"]({"reason": reason + " private"}), "other")

    def prepare_rejected_export(self):
        self.lab.cache_proof = {}
        self.lab.cache = Mock(return_value={})
        self.lab.probe_kvm = Mock()
        self.lab.venv = self.lab.root / "sdk"
        (self.lab.root / "api").write_text("private")
        results = self.lab.root / "results"
        results.mkdir()
        return results

    def test_first_loop_sdk_and_transport_exceptions_are_public_by_name_only(self):
        results = self.prepare_rejected_export()
        for step, error in [
            ("command", "CommandExitException"), ("directory", "Exception"),
            ("create", "TemplateException"), ("create", "ConnectTimeout"),
            ("command", "ConnectError"), ("read", "ReadTimeout"),
            ("read", "ReadError"), ("write", "WriteError"),
            ("kill", "RemoteProtocolError"), ("create", "LocalProtocolError"),
        ]:
            with self.subTest(step=step, error=error):
                row = {"result": "FAIL", "step": step, "error_type": error, "reason": "private", "stderr": "private"}
                h["write"](results / "results.json", {"cases": {"first-sdk-loop": row}})
                self.lab.execute = Mock(side_effect=[1, OSError("private")])
                with self.assertRaises(OSError):
                    self.lab.verify()
                self.lab.finish("FAIL")
                report = json.loads(self.lab.output.read_bytes())
                self.assertEqual(report["verifier_diagnostics"], {
                    "first-sdk-loop": {"step": step, "error_type": error, "check": "other"},
                })
                self.assertNotIn("private", json.dumps(report))

    def test_diagnostics_survive_a_rejected_export_without_publishing_raw_errors(self):
        results = self.prepare_rejected_export()
        for key, row, expected in [
            ("preflight", {"error_type": "CheckFailed", "reason": "accessible KVM required"}, "kvm-access"),
            ("runner_failure", {"phase": "sdk-import", "error_type": "CheckFailed", "reason": "SDK source mismatch"}, "sdk-source"),
            ("runner_failure", {"phase": "shim-setup", "error_type": "CheckFailed", "reason": "shim exited"}, "shim-exit"),
            ("first-sdk-loop", {"step": "create", "error_type": "ServiceBusyException"}, "ServiceBusyException"),
            ("first-sdk-loop", {"step": "native", "error_type": "CalledProcessError"}, "CalledProcessError"),
            ("raw-default", {"http": 503, "error_type": "CheckFailed", "reason": "raw create status"}, "raw-create-status"),
            ("raw-sixty", {"error_type": "ReadTimeout"}, "ReadTimeout"),
            ("runner_failure", {"phase": "private", "error_type": "private", "reason": "private"}, "other"),
        ]:
            with self.subTest(key=key, expected=expected):
                data = {"cases": {}}
                if key == "runner_failure":
                    data[key] = row
                else:
                    data["cases"][key] = {**row, "result": "FAIL", "stdout": "private"}
                h["write"](results / "results.json", data)
                self.lab.execute = Mock(side_effect=[1, OSError("private")])
                with self.assertRaises(OSError):
                    self.lab.verify()
                self.assertEqual(self.lab.report["steps"]["summary"], "FAIL")
                self.assertNotIn("gate", self.lab.report)
                diagnostics = self.lab.report["verifier_diagnostics"]
                self.assertEqual(set(diagnostics), {key})
                self.assertIn(expected, diagnostics[key].values())
                self.assertNotIn("private", json.dumps(self.lab.report))

    def test_rejects_oversized_or_invalid_diagnostics(self):
        path = self.lab.root / "results.json"
        for contents in (b"{}", b"not json", b'{"cases":{},"cases":{}}', b" " * (1 << 20) + b"{}"):
            path.write_bytes(contents)
            with self.assertRaises((ValueError, KeyError)):
                h["read_results"](path)

    def test_lifecycle_observations_keep_first_probe_and_failed_stream_timings(self):
        cases = {}
        for mode in ("sdk-delete", "native-delete", "expiry"):
            cases[mode] = {"result": "FAIL", "response_s": .02, "convergence_s": 1.2, "convergence_upper_s": 1.3,
                           "sandbox_id": "private", "cr_uid": "private"}
            cases[mode + "-route"] = {"result": "FAIL", "observations": [
                {"http": 200, "after_trigger_s": .027, "body": "private"},
                {"http": 502, "after_trigger_s": .25, "command_http": 502, "command_after_trigger_s": .26},
            ]}
            cases[mode + "-stream-close"] = {"result": "FAIL", "stream_finished": True,
                "observed_close_wait_s": 0.0, "stream_lifetime_s": 55.2, "close_after_trigger_s": -1.0,
                "expiry_uncertainty_s": .1, "stream_error_type": "ConnectionError", "error": "private"}
            cases[mode + "-release"] = {"result": "PASS", "first_observation_after_trigger_s": .03,
                "confirmed_release_after_trigger_s": .53, "cr_uid": "private"}
        observed = h["lifecycle_observations"]({"cases": cases})
        self.assertEqual(set(observed), {"sdk-delete", "native-delete", "expiry"})
        for mode, row in observed.items():
            self.assertEqual(row["route"], {"availability": "recorded", "http": 200, "after_trigger_s": .027})
            self.assertEqual(row["stream"], {"availability": "recorded", "stream_finished": True,
                "observed_close_wait_s": 0.0, "stream_lifetime_s": 55.2, "close_after_trigger_s": -1.0,
                "expiry_uncertainty_s": .1, "stream_error_type": "ConnectionError"})
            if mode == "expiry":
                self.assertEqual(row["trigger"], {"availability": "not_applicable"})
                self.assertEqual(row["release"], {"availability": "recorded", "convergence_s": 1.2,
                                                 "convergence_upper_s": 1.3})
            else:
                self.assertEqual(row["trigger"], {"availability": "recorded", "response_s": .02})
                self.assertEqual(row["release"]["confirmed_release_after_trigger_s"], .53)
        self.assertNotIn("private", json.dumps(observed))

    def test_lifecycle_projection_rejects_private_and_unbounded_values(self):
        for invalid in (True, "private", [], {}, float("nan"), float("inf"), -float("inf"), 10 ** 400, 1201, -1201):
            with self.subTest(invalid=type(invalid).__name__):
                row = {"result": "FAIL", "stream_finished": invalid, "response_s": invalid,
                       "observed_close_wait_s": invalid, "stream_lifetime_s": invalid,
                       "close_after_trigger_s": invalid, "expiry_uncertainty_s": invalid,
                       "exit_code": invalid, "stream_error_type": invalid,
                       "convergence_s": invalid, "convergence_upper_s": invalid,
                       "observations": [{"http": invalid, "after_trigger_s": invalid,
                                         "command_http": invalid, "command_after_trigger_s": invalid,
                                         "file_class": invalid, "command_class": invalid}],
                       "details": {"http": 200}, "reason": "private"}
                cases = {name: row for name in ("native-delete", "native-delete-route", "native-delete-stream-close")}
                observed = h["lifecycle_observations"]({"cases": cases})["native-delete"]
                expected_stream = {"availability": "recorded", "stream_error_type": "other"}
                if invalid is True:
                    expected_stream["stream_finished"] = True
                self.assertEqual(observed["stream"], expected_stream)
                self.assertEqual(observed["trigger"], {"availability": "unavailable"})
                self.assertEqual(observed["route"], {"availability": "unavailable"})
                self.assertNotIn("private", json.dumps(observed, allow_nan=False))

    def test_lifecycle_projection_distinguishes_missing_and_not_run(self):
        cases = {"native-delete-route": {"result": "NOT_RUN", "observations": [{"http": 200}]},
                 "native-delete-stream-close": {"result": "NOT_RUN", "stream_error_type": "private"},
                 "sdk-delete-route": {"result": "FAIL", "observations": [{"http": 503, "after_trigger_s": .2,
                     "file_class": "state_unconfirmed", "command_http": 502, "command_after_trigger_s": .3,
                     "command_class": "confirmed_missing"}]},
                 "expiry-stream-close": {"result": "FAIL", "stream_finished": False,
                     "stream_lifetime_s": None, "close_after_trigger_s": None, "expiry_uncertainty_s": .1}}
        observed = h["lifecycle_observations"]({"cases": cases})
        self.assertEqual(observed["native-delete"]["route"], {"availability": "not_run"})
        self.assertEqual(observed["native-delete"]["stream"], {"availability": "not_run"})
        self.assertEqual(observed["native-delete"]["trigger"], {"availability": "unavailable"})
        self.assertEqual(observed["sdk-delete"]["route"]["command_class"], "confirmed_missing")
        self.assertEqual(observed["expiry"]["stream"], {"availability": "recorded", "stream_finished": False,
                                                       "expiry_uncertainty_s": .1})

    def test_lifecycle_diagnostics_survive_rejected_summary_without_granting_verdicts(self):
        results = self.prepare_rejected_export()
        h["write"](results / "results.json", {"cases": {"native-delete-route": {"result": "FAIL",
            "observations": [{"http": 200, "after_trigger_s": .027, "body": "private"}]}}})
        self.lab.execute = Mock(side_effect=[1, OSError("private")])
        with self.assertRaises(OSError):
            self.lab.verify()
        self.assertEqual(self.lab.report["lifecycle_observations"]["native-delete"]["route"],
                         {"availability": "recorded", "http": 200, "after_trigger_s": .027})
        self.assertNotIn("gate", self.lab.report)
        self.assertNotIn("counts", self.lab.report)
        self.assertNotIn("private", json.dumps(self.lab.report))

    def test_partial_or_invalid_cleanup(self):
        self.assertEqual(self.lab.cleanup(), 0)
        self.assertEqual(json.loads(self.lab.output.read_bytes())["steps"]["cleanup"], "NOT_RUN")
        self.lab.start.parent.mkdir(parents=True)
        self.lab.start.write_text("placeholder")
        self.lab.report["rendered_script_sha256"] = h["sha"](self.lab.start)
        h["write"](self.lab.output, self.lab.report)
        (self.lab.root / "started").touch()
        self.lab.stack_env = Mock(return_value={})
        self.lab.execute = Mock(side_effect=[0, h["NODE"].encode()])
        with self.assertRaises(ValueError):
            self.lab.cleanup()
        self.assertEqual(json.loads(self.lab.output.read_bytes())["steps"]["cleanup"], "FAIL")
        self.lab.start.write_text("modified")
        self.lab.execute.reset_mock()
        with self.assertRaises(ValueError):
            self.lab.cleanup()
        self.lab.execute.assert_not_called()

    def test_public_details_never_copy_private_values(self):
        details = h["first_details"]({"step": "create", "stdout": "private", "error": "private",
                                      "http": 503, "bytes": "private", "kill_accepted": "private"})
        self.assertEqual(details, {"step": "create", "http": 503, "stdout_matches": False})
        self.assertEqual(h["safe_step"]("template-build"), "template-build")
        self.assertEqual(h["safe_step"]("instance-1-metrics-peer"), "instance-1-metrics-peer")
        self.assertEqual(h["safe_step"]("instance-1-private"), "other")


if __name__ == "__main__":
    unittest.main()
