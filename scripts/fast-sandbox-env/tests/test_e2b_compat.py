# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Disposable local tests of the verifier, never real-backend acceptance."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from threading import Event, Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("e10", ROOT / "verify/e2b-compat.py")
e10 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(e10)


@contextmanager
def server(handler):
    instance = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(instance.server_port)
    finally:
        instance.shutdown()
        instance.server_close()
        thread.join(timeout=2)


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = patch.dict(os.environ, E10_NATIVE_API_KEY="test-native-key")
        self.key.start()
        self.addCleanup(self.key.stop)
        self.native = e10.Native({"native_url": "http://127.0.0.1:1/v1", "context": "kind-test", "namespace": "test"}, "e10-test")

    def item(self, ident="sandbox-a", case="lost"):
        return {"id": ident, "metadata": {**self.native.metadata(case), "e2b-shim-adapter": "e10-test"},
                "status": {"state": "Running"}}

    def page(self, records, page=1, total=1, pages=1, more=False):
        return 200, {"items": records, "pagination": {"page": page, "pageSize": 20, "totalItems": total,
                                                       "totalPages": pages, "hasNextPage": more}}

    def test_disabled_before_config_sdk_or_network(self):
        env = dict(os.environ, E2B_COMPAT_VERIFY="0", E10_PYTHON="/must-not-execute")
        result = subprocess.run(["bash", str(ROOT / "integration-env.sh"), "verify-e2b-compat", "--spec", "/absent"],
                                env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("disabled", result.stderr)
        with patch.dict(os.environ, E2B_COMPAT_VERIFY="0"), patch.object(e10, "http", side_effect=AssertionError("network forbidden")):
            self.assertEqual(e10.main([]), 2)

    def test_redirects_are_not_followed_and_mutations_not_retried(self):
        calls = []

        class Handler(Quiet):
            def do_POST(self):
                calls.append(self.path)
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(307)
                self.send_header("Location", "/second")
                self.send_header("Content-Length", "0")
                self.end_headers()

        with server(Handler) as url:
            self.assertEqual(e10.http("POST", url + "/first", data=b"x")[0], 307)
        self.assertEqual(calls, ["/first"])

    def test_http_body_limit(self):
        class Handler(Quiet):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"x" * (e10.LIMIT + 1))

        with server(Handler) as url, self.assertRaises(AssertionError):
            e10.http("GET", url)

    def test_discovery_walks_pages_with_exact_double_encoded_filter(self):
        calls = []
        records = [self.item("sandbox-" + str(i)) for i in range(21)]

        def call(method, path):
            calls.append((method, path))
            query = parse_qs(urlsplit(path).query)
            self.assertEqual(parse_qs(query["metadata"][0]), {"osep0027-run": ["e10-test"], "osep0027-case": ["lost"]})
            page = int(query["page"][0])
            return self.page(records[:20] if page == 1 else records[20:], page, 21, 2, page == 1)

        with patch.object(self.native, "call", side_effect=call):
            self.assertEqual(len(self.native.discover("lost")), 21)
        self.assertEqual(len(calls), 2)

    def test_discovery_rejects_foreign_duplicate_partial_and_unbounded_results(self):
        foreign = self.item()
        foreign["metadata"]["osep0027-run"] = "foreign"
        cases = [self.page([foreign]), self.page([self.item(), self.item()], total=2),
                 self.page([self.item()], total=2), self.page([], pages=6, total=101, more=True),
                 self.page([], page=2), self.page([], total=0, pages=0, more="false")]
        for response in cases:
            with self.subTest(response=response), patch.object(self.native, "call", return_value=response), self.assertRaises(AssertionError):
                self.native.discover("lost")

    def test_delete_rechecks_ownership_and_never_replays(self):
        foreign = self.item()
        foreign["metadata"]["e2b-shim-adapter"] = "foreign"
        with patch.object(self.native, "call", return_value=(200, foreign)) as call, self.assertRaises(AssertionError):
            self.native.delete("sandbox-a")
        self.assertEqual(call.call_count, 1)
        with patch.object(self.native, "call", side_effect=[(200, self.item()), (503, None)]) as call, self.assertRaises(AssertionError):
            self.native.delete("sandbox-a")
        self.assertEqual([args.args[0] for args in call.call_args_list], ["GET", "DELETE"])

    def test_native_api_absence_also_requires_cr_absence(self):
        with patch.object(self.native, "call", return_value=(404, None)), patch.object(self.native, "cr_uid", return_value="uid"):
            self.assertFalse(self.native.absent("sandbox-a"))
        with patch.object(self.native, "call", return_value=(503, None)), self.assertRaises(AssertionError):
            self.native.absent("sandbox-a")

    def test_lost_response_relay_consumes_one_201_and_returns_no_body(self):
        calls = []

        class Handler(Quiet):
            def do_POST(self):
                calls.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(201)
                self.end_headers()
                self.wfile.write(b'{"envdAccessToken":"must-never-appear-in-evidence"}')

        with server(Handler) as url, e10.lost_response_relay(url + "/compat/e2b", "test") as (relay, state):
            with self.assertRaises(OSError):
                e10.http("POST", relay + "/v2/sandboxes", data=b'{"templateID":"base"}')
        self.assertEqual(state, {"requests": 1, "upstream_status": 201})
        self.assertEqual(calls, [("/compat/e2b/v2/sandboxes", {"templateID": "base"})])

    def test_public_file_changes_only_authentication_header(self):
        sandbox = SimpleNamespace(connection_config=SimpleNamespace(sandbox_headers={"X-Access-Token": "own-secret",
                                  "E2b-Sandbox-Id": "sandbox-a", "E2b-Sandbox-Port": "49983"}), envd_api_url="http://127.0.0.1:1")
        with patch.object(e10, "http", return_value=(401, b"")) as call:
            e10.public_file(sandbox, "/home/ubuntu/test", None)
            self.assertNotIn("X-Access-Token", call.call_args.args[2])
            e10.public_file(sandbox, "/home/ubuntu/test", "other-token")
            self.assertEqual(call.call_args.args[2]["X-Access-Token"], "other-token")
            self.assertEqual(call.call_args.args[2]["E2b-Sandbox-Id"], "sandbox-a")
        self.assertEqual(sandbox.connection_config.sandbox_headers["X-Access-Token"], "own-secret")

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

    def test_spec_validation_rejects_incomplete_versions_and_cache_mismatch(self):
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
                    runtime_nodes=["lab-control-plane"], timeout_max_seconds=3600, native_timeout_receipt=str(policy))
        with patch.object(e10.platform, "system", return_value="Linux"), patch.object(e10.platform, "machine", return_value="x86_64"), \
                patch.object(e10.os, "access", return_value=True), patch.object(e10, "version", return_value=e10.SDK_VERSION), \
                patch.object(e10, "process_identity", return_value=(12345, 12345)):
            e10.preflight(spec, e10.Results(self.root))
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
            with self.assertRaises(Exception):
                e10.preflight(invalid, e10.Results(self.root))  # Text receipt is not a CA bundle.
            with patch.dict(os.environ, E10_EXPECTED_CACHE_STATE="cold"), self.assertRaises(AssertionError):
                e10.preflight(spec, e10.Results(self.root))
            del versions["native_server_commit"]
            with self.assertRaises(AssertionError):
                e10.preflight(spec, e10.Results(self.root))

    def test_native_url_never_accepts_remote_embedded_credentials_or_queries(self):
        for url in ["http://example.test/v1", "http://127.0.0.1:80/v1?secret=x", "http://u:p@127.0.0.1:80/v1",
                    "http://127.0.0.1:80/v1#fragment", "http://127.0.0.1:80/other"]:
            with self.subTest(url=url), self.assertRaises(AssertionError):
                e10.loopback_url(url)

    def test_unsafe_manual_workflow_is_not_shipped_in_e10a(self):
        self.assertFalse((ROOT.parents[1] / ".github/workflows/e2b-shim-gate1a.yml").exists())

    def test_expiry_accepts_retained_terminal_cr_and_rejects_uid_replacement(self):
        item = self.item(case="expiry")
        item["status"]["state"] = "Terminated"
        cr = {"metadata": {"uid": "original"}, "status": {"runtime": {"state": "Stopped"}}}
        with patch.object(self.native, "call", return_value=(200, item)), \
                patch.object(self.native, "cr_observation", return_value=cr), \
                patch.object(self.native, "runtime_paths_absent", return_value=True), \
                patch.object(self.native, "vmm_absent", return_value=True):
            outcome = self.native.wait_expired("sandbox-a", "original", "node")
            self.assertTrue(outcome["cr_retained"])
            self.assertEqual(outcome["native_state"], "Terminated")
            with self.assertRaises(AssertionError):
                self.native.wait_expired("sandbox-a", "replacement", "node")

    def test_uid_paths_use_full_sandbox_uid_and_32_character_jail_name(self):
        self.native.spec["runtime_nodes"] = ["lab-control-plane"]
        uid = "7ba65cd1-ead4-49f8-b4ff-f6166ab25d39"
        with patch.object(e10.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.assertTrue(self.native.runtime_paths_absent("lab-control-plane", uid))
            paths = [call.args[0][-1] for call in run.call_args_list]
            self.assertEqual(paths, ["/var/lib/fast-sandbox/firecracker/sandboxes/" + uid,
                                     "/var/lib/fast-sandbox/firecracker/jails/firecracker/" + uid[:32]])
            self.assertTrue(all(call.args[0][3:6] == ["test", "!", "-e"] for call in run.call_args_list))

    def test_stream_requires_live_control_and_excludes_its_own_timeout(self):
        release = Event()

        def run(command, **opts):
            opts["on_stdout"]("e10-stream-start\n")
            release.wait(2)
            return SimpleNamespace(exit_code=143)

        stream = e10.Stream(SimpleNamespace(commands=SimpleNamespace(run=run)))
        release.set()
        self.assertEqual(stream.closed()["exit_code"], 143)
        stream.details = {"error_type": "TimeoutException"}
        with self.assertRaises(AssertionError):
            stream.closed()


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

    def test_route_503_then_404_retains_both_observations(self):
        clock = [0.0]
        with patch.object(e10, "public_file", side_effect=[(503, b""), (404, b"")]), \
                patch.object(e10.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(e10.time, "sleep", side_effect=lambda t: clock.__setitem__(0, clock[0]+t)):
            result = e10.route_absent(None, "/file")
        self.assertEqual(result["observations"], [{"http": 503, "elapsed_s": 0}, {"http": 404, "elapsed_s": .25}])

    def test_pair_preserves_defaults_and_separates_serve_arguments(self):
        spec = dict(native_url="http://127.0.0.1:1/v1", timeout_max_seconds=3600, native_template_id="tpl-a",
                    default_user="ubuntu", shim_binary="/fixture/shim", process_mode="serve",
                    listen_ports={"adapter": 18084, "router": 18085})
        # Launch is mocked; real identity validation has dedicated R4 fixtures.
        with tempfile.TemporaryDirectory() as source:
            binary = Path(source) / "shim"
            binary.write_text("fixture-not-executed")
            spec.update(shim_binary=str(binary), shim_sha256=e10.digest(binary))
            with patch.object(e10, "process_identity", return_value=(os.geteuid(), os.getegid())):
                pair = e10.Pair(spec, "fixture", self.root.resolve())
        config = json.loads(pair.path.read_text())
        self.assertNotIn("timeout_default_seconds", config)
        self.assertNotIn("timeout_min_seconds", config)
        process = SimpleNamespace(poll=lambda: None, pid=42)
        with patch.object(e10.subprocess, "Popen", return_value=process) as start, \
                patch.object(e10, "http", return_value=(200, b"")), \
                patch.object(e10, "process_identity", return_value=(os.geteuid(), os.getegid())):
            pair.start("adapter")
            pair.start("router")
        self.assertEqual(start.call_count, 1)
        args = start.call_args.args[0]
        self.assertEqual(args[1], "serve")
        self.assertEqual(args[-2:], ["--router-listen", "127.0.0.1:18085"])

    def test_vmm_observer_is_read_only_and_failure_is_not_absence(self):
        self.native.spec["runtime_nodes"] = ["test-node"]
        uid = "00000000-0000-0000-0000-000000000001"
        for code in (0, 1, 2):
            with patch.object(e10.subprocess, "run", return_value=SimpleNamespace(returncode=code)) as run:
                if code == 2:
                    with self.assertRaises(AssertionError):
                        self.native.vmm_absent("test-node", uid)
                else:
                    self.assertEqual(self.native.vmm_absent("test-node", uid), code == 0)
                self.assertEqual(run.call_args.args[0][:5], ["docker", "exec", "test-node", "sh", "-c"])
                self.assertIn('/comm', run.call_args.args[0][5])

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

    def test_run_interrupt_is_saved_and_propagated(self):
        results = e10.Results(self.root)
        with self.assertRaises(e10.RunInterrupted), results.case("first-sdk-loop"):
            raise e10.RunInterrupted("stop")
        self.assertEqual(results.data["cases"]["first-sdk-loop"]["result"], "FAIL")


class OrchestrationTests(unittest.TestCase):
    """Local disposable state machine; never counts toward T1-T5 real evidence."""
    def exercise(self, *, compat_delete=204, broken_stream=False, first_failure=False, stalled_ttl=False, restart_failure=False):
        clock, rows, calls = [0.0], {}, []
        files, streams = {}, {}
        run = "e10-fixture"
        spec = dict(native_url="http://127.0.0.1:1/v1", context="kind-test", namespace="test", default_user="ubuntu",
                    cache_state="hot", runtime_nodes=["test-node"], timeout_max_seconds=3600)
        pair = SimpleNamespace(urls={"adapter": "http://127.0.0.1:2", "router": "http://127.0.0.1:3"},
                               env={"E10_ADAPTER_KEY": "fixture-key"}, restart_adapter=lambda: None)

        def active(ident):
            row = rows.get(ident)
            return bool(row and not row["deleted"] and (clock[0] < row["end"] or stalled_ttl and row["case"] == "lost"))

        def allocate(case, ttl):
            ident = "sandbox-" + str(len(rows)+1)
            rows[ident] = dict(case=case, end=clock[0]+ttl, ttl=ttl, deleted=False)
            return ident

        def native_call(method, path):
            ident = path.rsplit("/", 1)[1]
            row = rows[ident]
            item = dict(id=ident, metadata={**native.metadata(row["case"]), "e2b-shim-adapter": run},
                        status={"state": "Running" if active(ident) else "Terminated"},
                        createdAt="2026-12-03T00:00:00Z",
                        expiresAt=e10.datetime.fromtimestamp(e10.datetime(2026, 12, 3, tzinfo=e10.timezone.utc).timestamp()
                                                           + row["ttl"], e10.timezone.utc).isoformat())
            if method == "DELETE":
                row["deleted"] = True
                return 204, None
            return (404, None) if row["deleted"] else (200, item)

        def discover(case):
            matches = [native_call("GET", "/sandboxes/"+ident)[1] for ident, row in rows.items()
                       if not row["deleted"] and row["case"] == case]
            native.owned.update(item["id"] for item in matches)
            return matches

        def http(method, url, headers=None, data=None, timeout=10):
            parsed = urlsplit(url)
            if parsed.path == "/files":
                ident = headers["E2b-Sandbox-Id"]
                if headers.get("X-Access-Token") != "token-" + ident:
                    return 401, b""
                return (200, files[ident, parse_qs(parsed.query)["path"][0]].encode()) if active(ident) else (
                    404 if rows[ident]["deleted"] else 503, b"")
            if not parsed.path.startswith("/compat/e2b/"):
                return 404, b""
            if headers.get("X-API-KEY") != "fixture-key":
                return 401, b""
            if method == "DELETE" and parsed.path.startswith("/compat/e2b/sandboxes/"):
                if compat_delete == 204:
                    rows[parsed.path.rsplit("/", 1)[1]]["deleted"] = True
                return compat_delete, b""
            if method == "POST" and parsed.path == "/compat/e2b/v2/sandboxes":
                body = json.loads(data)
                ttl = body.get("timeout", 300)
                if "autoPause" in body or "Idempotency-Key" in headers or type(ttl) is not int or not 60 <= ttl <= 3600:
                    return 400, b"{}"
                ident = allocate(body["metadata"]["osep0027-case"], ttl)
                return 201, json.dumps({"sandboxID": ident}).encode()
            return 501, b"{}"

        class SDK:
            @staticmethod
            def create(**opts):
                calls.append(opts)
                ttl = opts.get("timeout", 300)
                if not 60 <= ttl <= 3600:
                    class InvalidArgumentException(Exception):
                        pass
                    raise InvalidArgumentException("fixture")
                case = opts["metadata"]["osep0027-case"]
                ident = allocate(case, ttl)
                if opts["api_url"].startswith("http://lost") or first_failure and case == "first":
                    raise OSError("fixture-response-lost-secret")

                def kill():
                    was_alive = not rows[ident]["deleted"]
                    rows[ident]["deleted"] = True
                    if ident in streams and not broken_stream:
                        streams[ident].finished_at = clock[0]
                        streams[ident].finished.set()
                    return was_alive

                def read(path):
                    if restart_failure and path.endswith("-restart"):
                        raise OSError("fixture-serve-restart-503")
                    return files[ident, path]

                return SimpleNamespace(sandbox_id=ident, envd_api_url="http://127.0.0.1:3",
                    connection_config=SimpleNamespace(sandbox_headers={"X-Access-Token": "token-"+ident,
                                                                       "E2b-Sandbox-Id": ident}),
                    files=SimpleNamespace(write=lambda path, data: files.__setitem__((ident, path), data), read=read), kill=kill)

        class FakeStream:
            def __init__(self, sandbox):
                self.ident, self.finished = sandbox.sandbox_id, Event()
                streams[self.ident] = self

            def closed(self, trigger=None):
                assert not broken_stream and not active(self.ident)
                return {"close_after_trigger_s": clock[0] - trigger}

        @contextmanager
        def relay(*args):
            yield "http://lost/compat/e2b", {"requests": 1, "upstream_status": 201}

        uid = lambda ident: "00000000-0000-0000-0000-" + ident.split("-")[-1].zfill(12)
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, E10_NATIVE_API_KEY="fixture-key"):
            native = e10.Native(spec, run)
            results = e10.Results(Path(temp))
            results.data["run"] = run
            with patch.object(e10, "http", side_effect=http), patch.object(native, "call", side_effect=native_call), \
                    patch.object(native, "discover", side_effect=discover), \
                    patch.object(native, "cr_uid", side_effect=lambda ident: "" if rows[ident]["deleted"] else uid(ident)), \
                    patch.object(native, "cr_observation", side_effect=lambda ident: None if rows[ident]["deleted"] else {
                        "metadata": {"uid": uid(ident)}, "status": {"runtime": {"state": "Running" if active(ident) else "Stopped"}}}), \
                    patch.object(native, "locate_runtime", return_value="test-node"), \
                    patch.object(native, "runtime_paths_absent", side_effect=lambda node, u: not active("sandbox-"+str(int(u[-12:])))), \
                    patch.object(native, "vmm_absent", side_effect=lambda node, u: not active("sandbox-"+str(int(u[-12:])))), \
                    patch.object(e10, "lost_response_relay", relay), patch.object(e10, "Stream", FakeStream), \
                    patch.object(e10.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(e10.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0]+seconds)):
                e10.functional(spec, results, pair, native, SDK)
            return results.data, calls, rows

    def test_real_omission_native_default_and_full_raw_sdk_boundaries(self):
        data, calls, rows = self.exercise()
        default = next(opts for opts in calls if opts["metadata"]["osep0027-case"] == "sdk-default")
        self.assertNotIn("timeout", default)
        for case in ("raw-default", "sdk-default", "raw-sixty", "sdk-sixty", "raw-null", "raw-bool", "raw-float",
                     "raw-string", "raw-negative", "raw-zero", "raw-one", "raw-59", "raw-above-limit",
                     "sdk-zero", "sdk-one", "sdk-59", "sdk-above-limit", "repeat-delete"):
            self.assertEqual(data["cases"][case]["result"], "PASS", (case, data["cases"][case]))
        self.assertEqual(data["cases"]["sdk-default"]["native_interval_s"], 300)
        self.assertEqual(data["cases"]["tls-sdk"]["result"], "NOT_RUN")
        self.assertEqual(data["cases"]["permissions"]["result"], "NOT_RUN")
        self.assertEqual(data["cases"]["lost-response-product-cleanup"]["owner"], "native_finite_ttl")
        self.assertTrue(data["cases"]["lost-response-product-cleanup"]["cr_retained"])
        self.assertTrue(all(row["deleted"] for row in rows.values()))
        self.assertEqual(sum(data["coverage"]["T3"].values()), len(e10.PLAN["T3"]))
        self.assertEqual(data["result"], "NOT_RUN")

    def test_path_families_requires_real_non_v2_delete(self):
        data, _, rows = self.exercise(compat_delete=501)
        self.assertEqual(data["cases"]["raw-default"]["result"], "PASS")
        self.assertEqual(data["cases"]["path-families"]["result"], "FAIL")
        self.assertEqual(data["cases"]["path-families"]["delete_http"], 501)
        self.assertEqual(data["cases"]["external-receipts"]["result"], "NOT_RUN")
        self.assertEqual(data["cases"]["external-receipts"]["receipt_count"], 0)
        self.assertTrue(all(row["deleted"] for row in rows.values()))

    def test_stream_failures_do_not_hide_delete_reclamation_expiry_or_lost_create(self):
        data, _, rows = self.exercise(broken_stream=True)
        self.assertEqual(data["first_failure"]["case"], "sdk-delete-synchronous-close")
        for case in ("sdk-delete", "sdk-delete-release", "native-delete", "native-delete-release", "expiry",
                     "expiry-record-cleanup", "lost-response-single-create", "lost-response-product-cleanup", "operator-cleanup"):
            self.assertEqual(data["cases"][case]["result"], "PASS", (case, data["cases"][case]))
        self.assertEqual(data["cases"]["sdk-delete-stream-close"]["result"], "FAIL")
        self.assertTrue(all(row["deleted"] for row in rows.values()))

    def test_ambiguous_early_create_does_not_hide_independent_lifecycles(self):
        data, _, rows = self.exercise(first_failure=True)
        self.assertEqual(data["cases"]["first-sdk-loop"]["result"], "FAIL")
        self.assertEqual(data["cases"]["expiry"]["result"], "PASS")
        self.assertEqual(data["cases"]["native-delete"]["result"], "PASS")
        self.assertTrue(all(row["deleted"] for row in rows.values()))

    def test_ttl_failure_remains_failure_after_operator_deletion(self):
        data, _, _ = self.exercise(stalled_ttl=True)
        self.assertEqual(data["cases"]["lost-response-product-cleanup"]["result"], "FAIL")
        self.assertEqual(data["cases"]["operator-cleanup"]["result"], "PASS")
        self.assertEqual(data["result"], "FAIL")

    def test_restart_failure_does_not_hide_independent_lifecycles(self):
        data, _, _ = self.exercise(restart_failure=True)
        self.assertEqual(data["cases"]["adapter-restart"]["result"], "FAIL")
        self.assertEqual(data["cases"]["expiry"]["result"], "PASS")


if __name__ == "__main__":
    unittest.main()
