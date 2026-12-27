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
import json
import os
from pathlib import Path
import runpy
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

    def test_exact_push_scope(self):
        env = dict(GITHUB_ACTIONS="true", HOSTED_RUNNER="github-hosted", GITHUB_EVENT_NAME="push",
                   GITHUB_REPOSITORY="hpliStartAgain/OpenSandbox", GITHUB_SHA="f" * 40, RUNNER_TEMP="/tmp",
                   GITHUB_REF="refs/heads/ci/osep0027-e10d-hosted-kvm")
        with patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64"), \
                patch("platform.python_version", return_value="3.12.16"):
            h["check_hosted"](env)
            for key, value in (("HOSTED_RUNNER", "self-hosted"), ("GITHUB_EVENT_NAME", "pull_request"),
                               ("GITHUB_REF", "refs/heads/main"), ("GITHUB_REPOSITORY", "opensandbox-group/OpenSandbox"),
                               ("GITHUB_SHA", "main"), ("RUNNER_TEMP", ".")):
                with self.subTest(key=key), self.assertRaises(ValueError):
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

    def test_render_rejects_drift(self):
        with self.assertRaises(ValueError):
            h["lab_script"]("anything except the reviewed harness")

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
        self.lab.execute.return_value = b"d" * 64 + b"  images/x/manifest.json"
        self.assertTrue(self.lab.cache()["prewarmed"])

    def test_cold_needs_empty_fresh_pool_and_absent_cache(self):
        self.lab.mode = "cold"
        self.lab.pool = Mock(return_value=pool())
        self.lab.execute = Mock(return_value=b"absent")
        self.lab.kube = Mock(return_value=b'{"items":[]}')
        with self.assertRaises(ValueError):
            self.lab.cache()
        self.lab.pool.return_value = {"metadata": {"generation": 1}, "spec": {}, "status": {}}
        self.assertFalse(self.lab.cache()["prewarmed"])
        self.lab.execute.return_value = b"a" * 64
        with self.assertRaises(ValueError):
            self.lab.cache()
        self.lab.execute.side_effect = OSError()
        with self.assertRaises(OSError):
            self.lab.cache()
        self.lab.kube.return_value = b'{"items":[{}]}'
        with self.assertRaises(ValueError):
            self.lab.cache()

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
