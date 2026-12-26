# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software distributed
# under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
# CONDITIONS OF ANY KIND, either express or implied. See the License for the
# specific language governing permissions and limitations under the License.

"""Disposable local HTTP/Kubernetes fixtures; no Docker, KVM or remote services."""

import base64
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit


ENV_DIR = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("envd_only", ENV_DIR / "envd-only.py")
e9 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e9)
BINARY = b"disposable envd fixture"


class Fixture:
    def __init__(self):
        self.objects = {"templates": {}, "sandboxes": {}}
        self.created = {"templates": [], "sandboxes": []}
        self.requests = []
        self.tokens = {}
        self.routes = {}
        self.route_override = {}
        self.accept_invalid = None
        self.warm_spec = []
        self.warm_status = []
        self.evict_after_first = False
        self.schemas_match = True
        self.template_ca = False
        self.template_execd = False
        self.projected_secret = "fixture-s3-publish"
        self.build_fails = False
        self.lost_create = ""
        self.pool_ready = True
        self.condition_generation = 1
        self.store_matches = True
        self.ready = True
        self.delete_fails = False
        self.binary_mismatch = False
        self.initialized_golden = False
        self.unrelated_list_item = False
        self.cr_only_orphan = False
        self.acceptance_unknown = False
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.handle_request("GET")

            def do_POST(self):
                self.handle_request("POST")

            def do_DELETE(self):
                self.handle_request("DELETE")

            def reply(self, code, body=None, headers=None):
                self.send_response(code)
                data = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def handle_request(self, method):
                parsed = urlsplit(self.path)
                path = parsed.path
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"]))) if self.headers.get("Content-Length") else None
                fixture.requests.append((method, path, body, self.headers))
                if path == "/redirect":
                    return self.reply(302, headers={"Location": fixture.url + "/redirect-target"})
                if path == "/openapi.json":
                    model = {"injectExecd": {"type": "boolean", "default": True}, "readiness": {}, "format": {"enum": ["native", "overlaybd"]}}
                    return self.reply(200, {"components": {"schemas": {"CreateFsbTemplateRequest": {"properties": model if fixture.schemas_match else {}}}}})
                if path in ("/health", "/init", "/metrics", "/files"):
                    route = self.headers.get("OpenSandbox-Ingress-To", "")
                    ident = fixture.routes.get(route)
                    if ident not in fixture.objects["sandboxes"]:
                        return self.reply(404)
                    if path == "/health":
                        return self.reply(204)
                    if path == "/init":
                        if ident in fixture.tokens or fixture.initialized_golden:
                            return self.reply(409)
                        fixture.tokens[ident] = body["accessToken"]
                        return self.reply(204, headers={"X-Envd-Version": "0.8.0", "X-Envd-Defaults": '{"user":"ubuntu","fallback":false}'})
                    token = self.headers.get("X-Access-Token")
                    if token != fixture.tokens.get(ident):
                        kind = "missing" if token is None else "peer" if token in fixture.tokens.values() else "wrong"
                        if path != "/metrics" or fixture.accept_invalid != kind:
                            return self.reply(401)
                    if path == "/files":
                        if parse_qs(parsed.query) != {"path": ["/usr/local/bin/envd"], "username": ["ubuntu"]}:
                            return self.reply(400)
                        return self.reply(200, b"wrong binary" if fixture.binary_mismatch else BINARY)
                    return self.reply(200, b"metric 1\n")
                parts = path.strip("/").split("/")
                kind = parts[0]
                if kind not in fixture.objects:
                    return self.reply(404)
                if method == "POST" and len(parts) == 1:
                    ident = ("tpl-" if kind == "templates" else "fsb-") + str(len(fixture.created[kind]) + 1)
                    obj = {**body, "templateId" if kind == "templates" else "id": ident}
                    obj["status"] = {"phase": "Failed" if fixture.build_fails else "Succeeded",
                                     "manifestRef": body.get("publish", "") + "/build/manifest.json", "message": "credential-sensitive-build-log"} if kind == "templates" else {"state": "Running"}
                    fixture.objects[kind][ident] = obj
                    fixture.created[kind].append(obj)
                    if fixture.lost_create == kind:
                        if fixture.acceptance_unknown:
                            fixture.objects[kind].pop(ident)
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        return
                    return self.reply(201 if kind == "templates" else 202, obj)
                if method == "GET" and len(parts) == 1:
                    marker = dict(parse_qs(parse_qs(parsed.query)["metadata"][0]))[e9.LABEL][0]
                    items = [x for x in fixture.objects[kind].values() if x["metadata"][e9.LABEL] == marker]
                    if fixture.unrelated_list_item and fixture.created[kind]:
                        items.append({"id": "unrelated", "templateId": "unrelated", "metadata": {e9.LABEL: "another-run"}})
                    if fixture.cr_only_orphan and fixture.lost_create == kind:
                        items = []
                    page = int(parse_qs(parsed.query)["page"][0])
                    # Use one item per page to exercise independent API discovery on small fixtures.
                    return self.reply(200, {"items": items[page-1:page], "pagination": {"totalPages": len(items), "page": page, "hasNextPage": page < len(items)}})
                ident = parts[1]
                if method == "DELETE":
                    if fixture.delete_fails and kind == "sandboxes":
                        return self.reply(503, {"code": "FIXTURE::DELETE_FAILED", "message": "secret"})
                    fixture.objects[kind].pop(ident, None)
                    return self.reply(204)
                if ident not in fixture.objects[kind]:
                    return self.reply(404)
                if len(parts) > 2:
                    sandbox = base64.urlsafe_b64encode(ident.encode()).decode().rstrip("=")
                    fields = ["f1", "ZTktZml4dHVyZQ", sandbox, "49983", "k", "A" * 22]
                    for index, value in fixture.route_override.items():
                        fields[index] = value
                    route = ".".join(fields)
                    fixture.routes[route] = ident
                    return self.reply(200, {"endpoint": "internal-gateway:8080", "headers": {"OpenSandbox-Ingress-To": route}})
                return self.reply(200, fixture.objects[kind][ident])

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:" + str(self.server.server_port)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def kube(self, run, kind, name=None, selector=None, namespace=None):
        if kind == "configmaps":
            assert namespace == "e9-control-plane"
            return {"data": {"store": run.args.publish if self.store_matches else "s3://other/store"}}
        if kind == "sandboxpools.sandbox.fast.io":
            warm = [] if self.evict_after_first and self.created["sandboxes"] else self.warm_status
            return {"metadata": {"uid": "pool-uid", "generation": 1}, "spec": {"warmImages": self.warm_spec},
                    "status": {"readyPods": 1, "warmImages": warm,
                    "conditions": [{"type": k, "observedGeneration": self.condition_generation, "status": "True" if self.pool_ready else "False"} for k in e9.POOL_CONDITIONS]}}
        collection = "templates" if kind == e9.KINDS["templates"] else "sandboxes"
        label = e9.LABEL if collection == "templates" else "metadata.sandbox.fast.io/" + e9.LABEL
        def cr(ident, obj):
            value = {"metadata": {"name": ident, "generation": 1, "labels": {label: obj["metadata"][e9.LABEL]}}, "spec": {}, "status": {}}
            if collection == "templates":
                value["spec"] = {"image": obj["image"], "entrypoint": obj["entrypoint"], "readiness": obj["readiness"], "indexKey": ident,
                                 "machine": {"vcpu": "1", "memory": "512Mi"},
                                 "output": {"format": "native", "rootfsSize": "4Gi", "publish": obj["publish"], "publishSecretRef": {"name": self.projected_secret}}}
                value["status"] = {**obj["status"], "artifactDigest": "a" * 64}
                if self.template_ca:
                    value["spec"]["egressMitmCertificate"] = {"secretRef": {"name": "existing-ca"}}
                if self.template_execd:
                    value["spec"]["execd"] = "forbidden"
            else:
                value["spec"] = {"poolRef": obj["extensions"]["poolRef"]}
                value["status"] = {"observedGeneration": 1, "conditions": [{"type": "Ready", "status": "True" if self.ready else "False"}]}
            return value
        if selector:
            # Assert the real Fast Sandbox metadata-prefix contract.
            assert selector == f"{label}={run.args.run_id}", selector
            return {"items": [cr(k, v) for k, v in self.objects[collection].items() if v["metadata"][e9.LABEL] == run.args.run_id]}
        return cr(name, self.objects[collection][name]) if name in self.objects[collection] else None


class EnvdOnlyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="e9-disposable-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)
        self.config = self.root / "server.toml"
        self.config.write_text('[runtime]\ntype="kubernetes"\n[kubernetes]\nnamespace="e9-fixture"\nfastpath_resource_pool="e9-pool"\ntemplate_s3_publish_secret="fixture-s3-publish"\n')
        self.args = e9.parser().parse_args([
            "--run-id", "e9-fixture", "--context", "kind-e9-disposable", "--namespace", "e9-fixture", "--pool", "e9-pool",
            "--control-plane-namespace", "e9-control-plane",
            "--server-url", self.fixture.url, "--gateway-url", self.fixture.url, "--server-config", str(self.config),
            "--source-image", "registry.test/envd-e9-fixture@" + e9.MANIFEST,
            "--publish", "s3://fixture/e9/e9-fixture", "--publish-secret-ref", "fixture-s3-publish", "--evidence-dir", str(self.root / "evidence"),
            "--trusted-management-only", "--dedicated-source-repository"])
        self.args.evidence_dir.mkdir()
        self.wait_calls = []

    def run_action(self):
        run = e9.Run(self.args)
        fixture = self.fixture
        def immediate(name, seconds, check):
            self.wait_calls.append((name, seconds))
            value = check()
            e9.require(value, name + "-deadline")
            return value
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"E9_NATIVE_API_KEY": "never-save-api-key"}))
            stack.enter_context(patch.object(e9, "ENVD_SHA256", e9.digest(BINARY)))
            self.image_check = stack.enter_context(patch.object(e9, "check_image", return_value={"manifest": e9.MANIFEST}))
            stack.enter_context(patch.object(e9.Run, "kube", lambda run, *args, **kwargs: fixture.kube(run, *args, **kwargs)))
            stack.enter_context(patch.object(run, "wait", side_effect=immediate))
            code = run.execute()
        self.events = (self.args.evidence_dir / "events.jsonl").read_text()
        self.result = json.loads((self.args.evidence_dir / "result.json").read_text())
        evidence = self.events + json.dumps(self.result)
        for value in ("never-save-api-key", "credential-sensitive-build-log", "private-pull-error", *fixture.routes):
            self.assertNotIn(value, evidence)
        for _, _, _, headers in fixture.requests:
            if "X-Access-Token" in headers:
                self.assertNotIn(headers["X-Access-Token"], evidence)
        for token in fixture.tokens.values():
            self.assertNotIn(token, evidence)
        return code

    def test_two_fresh_instances_and_template_retained(self):
        self.assertEqual(self.run_action(), 0, self.result)
        self.assertTrue(self.result["template_retained"])
        self.assertEqual(self.fixture.objects["sandboxes"], {})
        self.assertEqual(len(self.fixture.created["sandboxes"]), 2)
        self.assertEqual(len(set(self.fixture.tokens.values())), 2)
        payload = self.fixture.created["templates"][0]
        self.assertIs(payload["injectExecd"], False)
        self.assertNotIn("env", payload)
        self.assertEqual(payload["entrypoint"], e9.ENTRYPOINT)
        self.assertEqual(payload["readiness"]["probe"], e9.PROBE)
        self.assertEqual(self.result["restore_mode"], "unconstrained")
        for route, ident in self.fixture.routes.items():
            probes = [h.get("X-Access-Token") for _, path, _, h in self.fixture.requests
                      if path == "/metrics" and h.get("OpenSandbox-Ingress-To") == route]
            self.assertIn(None, probes)
            for token in self.fixture.tokens.values():
                self.assertIn(token, probes)
            self.assertTrue(any(t and t not in self.fixture.tokens.values() for t in probes))
            self.assertEqual(probes[-1], self.fixture.tokens[ident])
        for method, path, body, headers in self.fixture.requests:
            if path == "/files":
                self.assertIn("X-Access-Token", headers)
            if path == "/init":
                self.assertEqual(method, "POST")
                self.assertEqual(body["defaultUser"], "ubuntu")

    def test_metrics_must_reject_missing_wrong_and_peer_tokens(self):
        for kind in ("missing", "wrong", "peer"):
            with self.subTest(kind=kind):
                self.fixture.accept_invalid = kind
                self.assertEqual(self.run_action(), 1)
                self.assertEqual(self.result["restores"], "FAIL")
                self.assertTrue(self.result["first_failure"]["step"].endswith("-metrics-" + kind))
                self.assertEqual(self.fixture.objects, {"templates": {}, "sandboxes": {}})

    def test_mismatched_route_rejected_before_health_or_initialization(self):
        for field, value in enumerate(("f2", "b3RoZXI", "ZnNiLTk5", "80", "ab", "bad")):
            with self.subTest(field=field):
                self.fixture.route_override = {field: value}
                self.assertEqual(self.run_action(), 1)
                self.assertEqual(self.result["first_failure"]["error"], "native-route-scope-mismatch")
                self.assertFalse(any(p in ("/health", "/init") for _, p, _, _ in self.fixture.requests))
                self.assertTrue(self.result["cleanup_confirmed"])

    def test_only_one_header_route_is_supported(self):
        route = "f1.ZTktZml4dHVyZQ.ZnNiLTE.49983.k." + "A" * 22
        headers = {"opensandbox-ingress-to": route}
        address = "internal-gateway:8080"
        self.assertEqual(e9.route_headers({"endpoint": address, "headers": headers}, "e9-fixture", "fsb-1"), headers)
        for endpoint in ({"endpoint": address + "/" + route}, {"endpoint": "fsb-1-49983.example.test"},
                         {"endpoint": address, "headers": {**headers, "OpenSandbox-Ingress-To": route}},
                         {"endpoint": address, "headers": {**headers, "X-Access-Token": "unexpected"}}):
            with self.assertRaises(e9.Failure):
                e9.route_headers(endpoint, "e9-fixture", "fsb-1")

    def test_optional_success_template_cleanup(self):
        self.args.delete_template = True
        self.assertEqual(self.run_action(), 0)
        self.assertFalse(self.result["template_retained"])
        self.assertEqual(self.fixture.objects, {"templates": {}, "sandboxes": {}})

    def test_ca_conflict_stops_before_network_or_image(self):
        original = self.config.read_bytes() + b'template_mitm_ca_secret="keep-existing"\n'
        self.config.write_bytes(original)
        self.assertEqual(self.run_action(), 1)
        self.assertIn("incompatible-template-mitm-ca", self.result["first_failure"]["error"])
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(self.fixture.requests, [])
        self.image_check.assert_not_called()

    def test_schema_mismatch_does_not_create(self):
        self.fixture.schemas_match = False
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["restores"], "NOT_RUN")
        self.assertEqual(self.result["first_failure"]["error"], "native-server-schema-mismatch")
        self.assertEqual(self.fixture.created["templates"], [])

    def test_pool_not_ready_does_not_create(self):
        self.fixture.pool_ready = False
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.fixture.created["templates"], [])

    def test_stale_condition_or_wrong_pool_uid_stops_before_allocation(self):
        self.fixture.condition_generation = 0
        self.assertEqual(self.run_action(), 1)
        self.fixture.condition_generation = 1
        self.args.pool_uid = "unrelated-pool"
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.fixture.created["templates"], [])

    def test_build_and_verify_existing_template_use_separate_resource_ownership(self):
        self.args.build_only = True
        self.assertEqual(self.run_action(), 0)
        self.assertEqual(self.result["restores"], "NOT_RUN")
        self.assertEqual(self.fixture.created["sandboxes"], [])
        self.args.build_only = False
        self.args.existing_template = self.result["template_id"]
        self.args.run_id = "separate-verification"
        self.args.restore_mode = "warm"
        self.fixture.warm_spec = [self.args.existing_template]
        self.fixture.warm_status = [{"image": self.args.existing_template, "observedGeneration": 1,
                                     "desiredFastlets": 2, "cachedFastlets": 2}]
        self.assertEqual(self.run_action(), 0)
        self.assertEqual(self.result["restores"], "PASS")
        self.assertEqual(self.result["restore_mode"], "warm")
        self.assertEqual(self.result["template_warm_status"], "READY")
        self.assertTrue(self.result["template_retained"])
        self.assertEqual(len(self.fixture.created["templates"]), 1)
        self.assertEqual(set(self.fixture.objects["templates"]), {self.args.existing_template})

    def test_missing_existing_template_is_not_reported_retained(self):
        self.args.existing_template = "tpl-missing"
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["error"], "template-cr-deadline")
        self.assertFalse(self.result["template_retained"])
        self.assertFalse(any(m == "DELETE" for m, *_ in self.fixture.requests))

    def test_warm_gate_rejects_missing_stale_partial_or_failed_state(self):
        self.args.build_only = True
        self.assertEqual(self.run_action(), 0)
        self.args.build_only = False
        self.args.existing_template = self.result["template_id"]
        self.args.restore_mode = "warm"
        self.args.run_id = "warm-check"
        self.fixture.warm_spec = [self.args.existing_template]
        status = {"image": self.args.existing_template, "observedGeneration": 1,
                  "desiredFastlets": 2, "cachedFastlets": 2}
        for change in (None, {"image": "other"}, {"observedGeneration": 0}, {"cachedFastlets": 1},
                       {"desiredFastlets": 0, "cachedFastlets": 0}, {"pullingFastlets": 1},
                       {"failedFastlets": 1, "lastError": "private-pull-error"}):
            with self.subTest(change=change):
                self.fixture.warm_status = [] if change is None else [{**status, **change}]
                self.assertEqual(self.run_action(), 1)
                self.assertEqual(self.result["first_failure"]["error"], "template-not-warm")
                self.assertEqual(self.result["restores"], "NOT_RUN")
                self.assertTrue(self.result["template_retained"])
                self.assertEqual(self.fixture.created["sandboxes"], [])
        self.assertEqual(self.result["template_warm_state"][0]["observedGeneration"], 1)
        self.assertEqual(self.result["template_warm_state"][0]["last_error_sha256"], e9.digest(b"private-pull-error"))
        self.fixture.warm_spec = []
        self.fixture.warm_status = [status]
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["error"], "template-not-warm")
        self.assertEqual(self.fixture.created["sandboxes"], [])

    def test_warm_gate_rechecked_before_second_allocation(self):
        self.args.restore_mode = "warm"
        self.fixture.warm_spec = ["tpl-1"]
        self.fixture.warm_status = [{"image": "tpl-1", "observedGeneration": 1, "desiredFastlets": 1, "cachedFastlets": 1}]
        self.fixture.evict_after_first = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["restores"], "FAIL")
        self.assertEqual(len(self.fixture.created["sandboxes"]), 1)
        self.assertTrue(self.result["cleanup_confirmed"])

    def test_on_demand_does_not_imply_a_cold_cache(self):
        self.args.restore_mode = "on-demand"
        self.fixture.warm_spec = ["other"]
        self.assertEqual(self.run_action(), 0)
        self.assertEqual(self.result["restore_mode"], "on-demand")
        self.assertEqual(self.result["template_warm_status"], "NOT_CONFIGURED")

    def test_on_demand_rejects_configured_or_reported_warm_image(self):
        self.args.restore_mode = "on-demand"
        self.fixture.warm_spec = ["tpl-1"]
        self.assertEqual(self.run_action(), 1)
        self.fixture.warm_spec = []
        self.fixture.warm_status = [{"image": "tpl-2"}]
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.fixture.created["sandboxes"], [])

    def test_ownership_discovery_collects_api_resources_across_filtered_pages(self):
        for name in ("first", "later"):
            self.fixture.objects["sandboxes"][name] = {"id": name, "metadata": {e9.LABEL: self.args.run_id}}
        run = e9.Run(self.args)
        run.api_key = "fixture"
        with patch.object(run, "kube", return_value={"items": []}):
            run.discover("sandboxes")
        self.assertEqual(run.ids["sandboxes"], {"first", "later"})

    def test_cleanup_lost_docker_create_response_by_private_label_and_name(self):
        create_args = []
        def docker(args, **kwargs):
            if args[1] == "pull":
                return b""
            if args[1:3] == ["image", "inspect"]:
                return json.dumps([{"Os":"linux", "Architecture":"amd64", "Id":e9.IMAGE_CONFIG}]).encode()
            if args[1] == "create":
                create_args.extend(args)
                raise e9.Failure("lost-create-response")
            if args[1] == "ps":
                self.assertIn("label=" + create_args[create_args.index("--label") + 1], args)
                self.assertIn("name=^/" + create_args[create_args.index("--name") + 1] + "$", args)
                return b"abcdef123456\n"
            self.assertEqual(args, ["docker", "rm", "-v", "abcdef123456"])
            return b""
        with patch.object(e9, "command", side_effect=docker) as execute:
            with self.assertRaisesRegex(e9.Failure, "lost-create-response"):
                e9.check_image("registry.test/source@" + e9.MANIFEST)
            self.assertEqual(execute.call_args.args[0], ["docker", "rm", "-v", "abcdef123456"])

    def test_wrong_source_digest_stops_before_network(self):
        self.args.source_image = "registry.test/envd-e9-fixture@sha256:" + "f" * 64
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.fixture.requests, [])

    def test_operator_provided_source_repository_keeps_pinned_digest(self):
        self.args.source_image = "registry.test/shared@" + e9.MANIFEST
        self.assertEqual(self.run_action(), 0)
        self.assertEqual(self.fixture.created["templates"][0]["image"], self.args.source_image)

    def test_source_repository_requires_dedication_acknowledgement(self):
        self.args.dedicated_source_repository = False
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.fixture.requests, [])

    def test_explicit_publish_secret_must_match_effective_config(self):
        self.args.publish_secret_ref = "other-s3-secret"
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["error"], "effective-server-s3-publish-secret-mismatch")
        self.assertEqual(self.fixture.requests, [])

    def test_native_publish_must_match_controller_store(self):
        self.fixture.store_matches = False
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["error"], "native-publish-must-match-platform-artifact-store")
        self.assertEqual(self.fixture.requests, [])

    def test_projected_publish_secret_must_match_explicit_reference(self):
        self.fixture.projected_secret = "wrong-projected-secret"
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["error"], "template-cr-publication-mismatch")
        self.assertEqual(self.fixture.objects["templates"], {})

    def test_projected_ca_fails_and_cleans_template(self):
        self.fixture.template_ca = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["step"], "template-cr")
        self.assertEqual(self.fixture.objects["templates"], {})
        self.assertEqual(self.fixture.created["sandboxes"], [])

    def test_injected_execd_fails_and_cleans_template(self):
        self.fixture.template_execd = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.fixture.objects["templates"], {})

    def test_storage_build_failure_is_not_pass(self):
        self.fixture.build_fails = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["restores"], "NOT_RUN")
        self.assertEqual(self.result["first_failure"]["error"], "native-template-build-failed")
        self.assertTrue(self.result["cleanup_confirmed"])

    def test_template_create_lost_response_discovered_and_deleted(self):
        self.fixture.lost_create = "templates"
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(len(self.fixture.created["templates"]), 1)
        self.assertEqual(self.fixture.objects["templates"], {})
        self.assertTrue(self.result["cleanup_confirmed"])

    def test_sandbox_create_lost_response_discovered_and_deleted(self):
        self.fixture.lost_create = "sandboxes"
        self.fixture.cr_only_orphan = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(len(self.fixture.created["sandboxes"]), 1)
        self.assertEqual(self.fixture.objects, {"templates": {}, "sandboxes": {}})
        self.assertTrue(self.result["cleanup_confirmed"])

    def test_unobserved_create_does_not_claim_cleanup_confirmed(self):
        self.fixture.lost_create = "sandboxes"
        self.fixture.acceptance_unknown = True
        self.assertEqual(self.run_action(), 1)
        self.assertFalse(self.result["cleanup_confirmed"])
        self.assertIn("cleanup-create-outcome-unresolved", self.events)

    def test_reused_run_marker_preserves_previous_resources(self):
        self.fixture.objects["sandboxes"]["fsb-old"] = {"id": "fsb-old", "metadata": {e9.LABEL: self.args.run_id},
                                                          "extensions": {"poolRef": self.args.pool}}
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["error"], "run-id-already-in-use")
        self.assertIn("fsb-old", self.fixture.objects["sandboxes"])
        self.assertFalse(any(method == "DELETE" for method, _, _, _ in self.fixture.requests))

    def test_initialized_golden_rejected_and_cleaned(self):
        self.fixture.initialized_golden = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["restores"], "FAIL")
        self.assertEqual(self.result["first_failure"]["step"], "instance-1-first-init")
        self.assertEqual(self.fixture.objects, {"templates": {}, "sandboxes": {}})

    def test_readiness_deadline_not_silently_extended(self):
        self.fixture.ready = False
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["restores"], "FAIL")
        self.assertEqual(self.result["first_failure"]["error"], "sandbox-ready-deadline")
        self.assertIn(("sandbox-ready", 30), self.wait_calls)
        self.assertTrue(self.result["cleanup_confirmed"])

    def test_guest_binary_mismatch_fails_and_cleans(self):
        self.fixture.binary_mismatch = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["first_failure"]["error"], "running-envd-hash-mismatch")
        self.assertTrue(self.result["cleanup_confirmed"])

    def test_cleanup_failure_is_reported_and_template_removed(self):
        self.fixture.delete_fails = True
        self.assertEqual(self.run_action(), 1)
        self.assertEqual(self.result["restores"], "PASS")
        self.assertFalse(self.result["cleanup_confirmed"])
        self.assertEqual(self.fixture.objects["templates"], {})
        self.assertEqual(len(self.fixture.objects["sandboxes"]), 2)

    def test_unrelated_resources_not_deleted(self):
        self.fixture.unrelated_list_item = True
        self.assertEqual(self.run_action(), 1)
        self.assertFalse(self.result["cleanup_confirmed"])
        deleted = [path for method, path, _, _ in self.fixture.requests if method == "DELETE"]
        self.assertFalse(any("unrelated" in path for path in deleted))

    def test_redirect_not_followed(self):
        http = e9.HTTP(lambda *args, **kwargs: None)
        with self.assertRaisesRegex(e9.Failure, "unexpected-status-302"):
            http.call("POST", self.fixture.url + "/redirect", {"X-Access-Token": "test"}, {})
        self.assertEqual(len(self.fixture.requests), 1)

    def test_entrypoint_help_dispatch_does_not_run_standard_stages(self):
        result = subprocess.run(["bash", str(ENV_DIR / "integration-env.sh"), "envd-only", "--help"],
                                env={**os.environ, "E9_PYTHON": sys.executable, "WORK": str(self.root / "unused")},
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--trusted-management-only", result.stdout)
        self.assertFalse((self.root / "unused").exists())

    def cli_arguments(self):
        arguments = []
        for key, value in vars(self.args).items():
            if isinstance(value, bool):
                if value:
                    arguments.append("--" + key.replace("_", "-"))
            elif value is not None:
                arguments.extend(["--" + key.replace("_", "-"), str(value)])
        return arguments

    def test_evidence_directory_cannot_be_overwritten(self):
        with self.assertRaises(FileExistsError):
            e9.main(self.cli_arguments())

    def test_build_only_rejects_restore_mode_before_running(self):
        with self.assertRaisesRegex(e9.Failure, "build-only-cannot-select-restore-mode"):
            e9.main(self.cli_arguments() + ["--build-only", "--restore-mode", "warm"])
        self.assertEqual(self.fixture.requests, [])


class SourceImageTest(unittest.TestCase):
    def test_slow_readiness_response_cannot_pass_after_budget(self):
        run = object.__new__(e9.Run)
        with patch.object(e9.time, "monotonic", side_effect=[0, 0, 31]):
            with self.assertRaisesRegex(e9.Failure, "sandbox-ready-deadline"):
                run.wait("sandbox-ready", 30, lambda: True)

    def test_stopped_container_inspection_always_removes_container_and_volumes(self):
        for mismatch in (False, True):
            with self.subTest(mismatch=mismatch):
                calls = []
                def archive(data):
                    output = io.BytesIO()
                    with tarfile.open(fileobj=output, mode="w") as tar:
                        entry = tarfile.TarInfo("file")
                        entry.size = len(data)
                        tar.addfile(entry, io.BytesIO(data))
                    return output.getvalue()
                def docker(args, **kwargs):
                    calls.append(args)
                    if args[1] == "pull":
                        return b""
                    if args[1:3] == ["image", "inspect"]:
                        return json.dumps([{"Os": "linux", "Architecture": "amd64", "Id": e9.IMAGE_CONFIG, "Config": {"User": ""}}]).encode()
                    if args[1] == "create":
                        return b"abcdef123456\n"
                    if args[1] == "cp":
                        if "passwd" in args[2]:
                            return archive(b"ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n")
                        return archive(b"wrong" if mismatch else BINARY)
                    return b""
                with patch.object(e9, "command", side_effect=docker), patch.object(e9, "ENVD_SHA256", e9.digest(BINARY)):
                    if mismatch:
                        with self.assertRaisesRegex(e9.Failure, "source-envd-hash-mismatch"):
                            e9.check_image("registry.test/source@" + e9.MANIFEST)
                    else:
                        self.assertEqual(e9.check_image("registry.test/source@" + e9.MANIFEST)["envd_sha256"], e9.digest(BINARY))
                self.assertEqual(calls[-1], ["docker", "rm", "-v", "abcdef123456"])
                self.assertFalse(any(c[1] in ("run", "start", "exec") for c in calls))

    def test_docker_manifest_image_id_still_requires_pinned_config(self):
        image = "registry.test/source@" + e9.MANIFEST
        def docker(args, **kwargs):
            if args[1] == "pull":
                return b""
            if args[1:3] == ["image", "inspect"]:
                return json.dumps([{"Os": "linux", "Architecture": "amd64", "Id": e9.MANIFEST}]).encode()
            self.assertEqual(args, ["docker", "manifest", "inspect", image])
            return b'{"config":{"digest":"unrelated"}}'
        with patch.object(e9, "command", side_effect=docker):
            with self.assertRaisesRegex(e9.Failure, "source-image-identity-mismatch"):
                e9.check_image(image)


if __name__ == "__main__":
    unittest.main()
