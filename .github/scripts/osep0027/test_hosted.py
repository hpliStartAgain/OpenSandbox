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
