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
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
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

    def test_usage_and_runbook_match_the_entrypoint(self):
        script = (ROOT / "integration-env.sh").read_text()
        synopsis = next(line for line in script.splitlines() if line.startswith("usage: integration-env.sh"))
        self.assertIn("verify-e2b-compat", synopsis.split("{")[1].rstrip("}").split("|"))
        guide = (ROOT / "verify/e2b-compat.md").read_text()
        example = json.loads(guide.split("```json", 1)[1].split("```", 1)[0])
        for name in ("wheelhouse_manifest", "install_receipt"):
            self.assertTrue(Path(example[name]).is_absolute())
        self.assertIn("integration-env.sh verify-e2b-compat", guide)

    def test_disabled_before_config_sdk_or_network(self):
        env = dict(os.environ, E2B_COMPAT_VERIFY="0", E10_PYTHON="/must-not-execute")
        result = subprocess.run(["bash", str(ROOT / "integration-env.sh"), "verify-e2b-compat", "--spec", "/absent"],
                                env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("disabled", result.stderr)
        with patch.dict(os.environ, E2B_COMPAT_VERIFY="0"), patch.object(e10, "http", side_effect=AssertionError("network forbidden")):
            self.assertEqual(e10.main([]), 2)

    def test_opt_in_help_keeps_the_source_tree_clean(self):
        for name in ("e2b-compat.sh", "e2b-compat.py", "e2b_evidence.py"):
            (self.root / name).write_bytes((ROOT / "verify" / name).read_bytes())
        result = subprocess.run(["bash", str(self.root / "e2b-compat.sh"), "--help"],
                                env={"PATH": os.defpath, "E2B_COMPAT_VERIFY": "1", "E10_PYTHON": sys.executable},
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--spec", result.stdout)
        self.assertFalse((self.root / "__pycache__").exists())

    def test_spec_hash_matches_the_bytes_reaching_preflight(self):
        path, output = self.root / "spec.json", self.root / "evidence"
        path.write_text("{}")
        load = e10.load_json

        def replace_then_read(source, **kwargs):
            # Simulate publication between option parsing and the actual JSON read.
            source.write_text('  {"audit_files": []}\n')
            return load(source, **kwargs)

        with (patch.dict(os.environ, E2B_COMPAT_VERIFY="1"), patch.object(e10.signal, "signal"),
              patch.object(e10.signal, "alarm"), patch.object(e10.os, "umask"), patch("builtins.print"),
              patch.object(e10, "load_json", side_effect=replace_then_read)):
            self.assertEqual(e10.main(["--spec", str(path), "--output", str(output)]), 1)
        data = json.loads((output / "results.json").read_text())
        self.assertEqual(data["cases"]["preflight"]["result"], "FAIL")
        self.assertEqual(data["spec_sha256"], e10.digest(path))
        self.assertNotIn("sdk_identity", data)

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

    def test_ambiguous_mutation_requires_explicit_no_retry(self):
        class Handler(Quiet):
            def do_POST(self):
                self.send_response(503)
                if self.path.endswith("/marked"):
                    self.send_header("Should-Retry", "false")
                self.end_headers()
        with server(Handler) as url:
            with self.assertRaisesRegex(AssertionError, "Should-Retry"):
                e10.http("POST", url + "/compat/e2b/unmarked")
            self.assertEqual(e10.http("POST", url + "/compat/e2b/marked")[0], 503)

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
                self.wfile.write(b'{"sandboxID":"sbx-1","envdAccessToken":"must-never-appear-in-evidence"}')

        with server(Handler) as url, e10.lost_response_relay(url + "/compat/e2b", "test") as (relay, state):
            with self.assertRaises(OSError):
                e10.http("POST", relay + "/v2/sandboxes", data=b'{"templateID":"base"}')
        self.assertEqual(state, {"requests": 1, "upstream_status": 201, "candidate": "sbx-1"})
        self.assertEqual(calls, [("/compat/e2b/v2/sandboxes", {"templateID": "base"})])

    def test_public_probe_changes_only_authentication_header(self):
        sandbox = SimpleNamespace(connection_config=SimpleNamespace(sandbox_headers={"X-Access-Token": "own-secret",
                                  "E2b-Sandbox-Id": "sandbox-a", "E2b-Sandbox-Port": "49983"}), envd_api_url="http://127.0.0.1:1")
        with patch.object(e10, "http", return_value=(401, b"")) as call:
            e10.public_probe(sandbox, "/home/ubuntu/test", None)
            self.assertNotIn("X-Access-Token", call.call_args.args[2])
            e10.public_probe(sandbox, "/home/ubuntu/test", "other-token")
            self.assertEqual(call.call_args.args[2]["X-Access-Token"], "other-token")
            self.assertEqual(call.call_args.args[2]["E2b-Sandbox-Id"], "sandbox-a")
        self.assertEqual(sandbox.connection_config.sandbox_headers["X-Access-Token"], "own-secret")

    def test_expiry_accepts_retained_terminal_cr_and_rejects_uid_replacement(self):
        item = self.item(case="expiry")
        item["status"]["state"] = "Terminated"
        cr = {"metadata": {"uid": "original"}, "status": {"runtime": {"state": "Stopped"}}}
        with patch.object(self.native, "call", return_value=(200, item)), \
                patch.object(self.native, "cr_observation", return_value=cr), \
                patch.object(self.native, "runtime_paths_absent", return_value=True), \
                patch.object(self.native, "vmm_absent", return_value=True):
            now = e10.time.monotonic()
            window = e10.ExpiryWindow(now - .1, now, now)
            outcome = self.native.wait_expired("sandbox-a", "original", "node", window)
            self.assertTrue(outcome["cr_retained"])
            self.assertEqual(outcome["native_state"], "Terminated")
            with self.assertRaises(AssertionError):
                self.native.wait_expired("sandbox-a", "replacement", "node", window)
            with patch.object(e10.time, "monotonic", return_value=now - .05):
                with self.assertRaisesRegex(e10.CheckFailed, "before latest expiry"):
                    self.native.wait_expired("sandbox-a", "original", "node", window)
            with patch.object(e10.time, "monotonic", return_value=now + 29.95):
                with self.assertRaisesRegex(e10.CheckFailed, "late physical release"):
                    self.native.wait_expired("sandbox-a", "original", "node", window)

    def test_uid_paths_use_full_sandbox_uid_and_32_character_jail_name(self):
        self.native.spec["runtime_nodes"] = ["lab-control-plane"]
        uid = "7ba65cd1-ead4-49f8-b4ff-f6166ab25d39"
        with patch.object(e10.subprocess, "run", return_value=SimpleNamespace(returncode=0, stderr=b"")) as run:
            self.assertTrue(self.native.runtime_paths_absent("lab-control-plane", uid))
            paths = [call.args[0][-1] for call in run.call_args_list]
            self.assertEqual(paths, ["/var/lib/fast-sandbox/firecracker/sandboxes/" + uid,
                                     "/var/lib/fast-sandbox/firecracker/jails/firecracker/" + uid[:32]])
            self.assertTrue(all(call.args[0][3:5] == ["sh", "-c"] for call in run.call_args_list))
            run.return_value.returncode = 42
            self.assertFalse(self.native.runtime_paths_absent("lab-control-plane", uid))
            run.return_value.returncode = 1
            with self.assertRaises(AssertionError):
                self.native.runtime_paths_absent("lab-control-plane", uid)

    def test_stream_requires_live_control_and_excludes_its_own_timeout(self):
        release = Event()

        def run(command, **opts):
            opts["on_stdout"]("e10-stream-start\n")
            release.wait(2)
            return SimpleNamespace(exit_code=143)

        stream = e10.Stream(SimpleNamespace(commands=SimpleNamespace(run=run)))
        release.set()
        self.assertEqual(stream.closed()["exit_code"], 143)
        for trigger in (stream.finished_at + .01, stream.finished_at - 11):
            with self.assertRaisesRegex(AssertionError, "trigger"):
                stream.closed(trigger)
        with self.assertRaisesRegex(e10.CheckFailed, "trigger"):
            stream.closed(stream.finished_at - 9.95, uncertainty=.1)
        stream.details = {"stream_error_type": "TimeoutException"}
        with self.assertRaises(AssertionError):
            stream.closed()

    def test_expected_stream_error_is_an_observation(self):
        release = Event()

        def run(command, **opts):
            opts["on_stdout"]("e10-stream-start\n")
            release.wait(2)
            raise ConnectionError("fixture-private")

        stream = e10.Stream(SimpleNamespace(commands=SimpleNamespace(run=run)))
        trigger = e10.time.monotonic()
        release.set()
        results = e10.Results(self.root)
        with results.case("expiry-stream-close") as detail:
            detail.update(stream.closed(trigger))
        row = results.data["cases"]["expiry-stream-close"]
        self.assertEqual(row["result"], "PASS")
        self.assertEqual(row["stream_error_type"], "ConnectionError")
        self.assertNotIn("error_type", row)
        self.assertNotIn("fixture-private", (self.root / "results.json").read_text())

    def test_failed_stream_close_retains_timing_and_distinguishes_no_close(self):
        for finished, error, trigger, lifetime, reason in (
                (True, None, 21, 10, "trigger"),
                (True, "TimeoutException", 19, 10, "own timeout"),
                (True, None, 149, 140, "own timeout"),
                (False, None, 19, None, "own timeout")):
            with self.subTest(finished=finished, error=error, trigger=trigger):
                stream = e10.Stream.__new__(e10.Stream)
                stream.started, stream.finished = 10, Event()
                stream.thread = SimpleNamespace(join=lambda **opts: None)
                stream.details = {} if error is None else {"stream_error_type": error}
                if finished:
                    stream.finished_at = stream.started + lifetime
                    stream.finished.set()
                results = e10.Results(self.root)
                with patch.object(e10.time, "monotonic", return_value=160):
                    with results.case("expiry-stream-close") as detail:
                        stream.closed(trigger, uncertainty=.125, detail=detail)
                row = results.data["cases"]["expiry-stream-close"]
                self.assertEqual(row["result"], "FAIL")
                self.assertIn(reason, row["reason"])
                self.assertIs(row["stream_finished"], finished)
                self.assertEqual(row["observed_close_wait_s"], 0)
                self.assertEqual(row["expiry_uncertainty_s"], .125)
                self.assertEqual(row["stream_lifetime_s"], lifetime)
                self.assertEqual(row["close_after_trigger_s"], stream.finished_at - trigger if finished else None)
                self.assertEqual(row.get("stream_error_type"), error)

    def test_unfinished_stream_does_not_read_pending_result(self):
        class Pending:
            def keys(self):
                raise AssertionError("unfinished stream result read")

        for pending in ({"exit_code": 0}, {"stream_error_type": "TimeoutException"}, Pending()):
            with self.subTest(pending=type(pending).__name__):
                stream = e10.Stream.__new__(e10.Stream)
                stream.started, stream.finished = 10, Event()
                stream.thread = SimpleNamespace(join=lambda **opts: None)
                stream.details = pending
                detail = {}
                with patch.object(e10.time, "monotonic", return_value=20), \
                        self.assertRaisesRegex(e10.CheckFailed, "own timeout"):
                    stream.closed(19, detail=detail)
                self.assertIs(detail["stream_finished"], False)
                self.assertIsNone(detail["stream_lifetime_s"])
                self.assertIsNone(detail["close_after_trigger_s"])
                self.assertNotIn("exit_code", detail)
                self.assertNotIn("stream_error_type", detail)

    def test_route_503_then_404_retains_both_observations(self):
        clock = [0.0]
        pending = 503, b'{"code":503,"message":"Service Unavailable"}'
        gone = 404, b'{"code":404,"message":"Not Found"}'
        with patch.object(e10, "public_probe", side_effect=[pending, pending, gone, gone]), \
                patch.object(e10.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(e10.time, "sleep", side_effect=lambda t: clock.__setitem__(0, clock[0]+t)):
            result = e10.route_absent(None, "/file")
        self.assertEqual([row["http"] for row in result["observations"]], [503, 404])

    def test_expiry_requires_both_routes_to_confirm_absence_together(self):
        pending = 503, b'{"code":503,"message":"The sandbox is not ready"}'
        unknown = 503, b'{"code":503,"message":"The sandbox state could not be confirmed"}'
        gone = 502, b'{"code":502,"message":"The sandbox was not found"}'
        live = 200, b"fixture"
        with patch.object(e10, "public_probe", return_value=gone):
            with self.assertRaisesRegex(e10.CheckFailed, "route observation deadline"):
                e10.route_absent(None, "/file", e10.time.monotonic() - 4.95, expiry=True, uncertainty=.1)
        for failure in ([pending, pending, live], [gone, pending, gone, live], [pending]*60, [unknown]*60):
            clock, detail = [0], {}
            with self.subTest(length=len(failure)), patch.object(e10, "public_probe", side_effect=failure), \
                    patch.object(e10.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(e10.time, "sleep", side_effect=lambda t: clock.__setitem__(0, clock[0]+t)):
                with self.assertRaises(AssertionError):
                    e10.route_absent(None, "/file", 0, detail, expiry=True)
                self.assertNotIn("confirmed_missing_s", detail)
        with patch.object(e10, "public_probe", side_effect=[unknown, pending, gone, pending, gone, gone]) as probe, \
                patch.object(e10.time, "sleep"):
            result = e10.route_absent(None, "/file", e10.time.monotonic(), expiry=True)
        self.assertEqual([args.args[1] for args in probe.call_args_list], ["/file", None]*3)
        self.assertEqual(result["observations"][0]["file_class"], "state_unconfirmed")
        self.assertEqual(result["observations"][-1]["command_class"], "confirmed_missing")
        self.assertIn("confirmed_missing_s", result)

    def test_readable_route_cannot_be_upgraded_by_later_denial(self):
        results = e10.Results(self.root)
        with patch.object(e10, "public_probe", side_effect=[(200, b"live"), (404, b"")]) as probe:
            with results.case("native-delete-route") as detail:
                e10.route_absent(None, "/file", e10.time.monotonic(), detail)
            self.assertEqual(probe.call_count, 1)
        row = results.data["cases"]["native-delete-route"]
        self.assertEqual(row["result"], "FAIL")
        self.assertEqual(len(row["observations"]), 1)
        self.assertEqual(row["observations"][0]["http"], 200)
        self.assertGreaterEqual(row["observations"][0]["after_trigger_s"], 0)
        self.assertNotIn("command_http", row["observations"][0])
        self.assertNotIn("live", (self.root / "results.json").read_text())

    def test_route_distinguishes_sdk_not_found_from_connection_failure(self):
        gone = 502, b'{"code":502,"message":"The sandbox was not found"}'
        error = 502, b'{"code":502,"message":"The connection to the sandbox failed"}'
        with patch.object(e10, "public_probe", return_value=gone):
            self.assertEqual(e10.route_absent(None, "/file")["command_http"], 502)
        for responses in ([error], [gone, error], [gone, (200, b"")]):
            with patch.object(e10, "public_probe", side_effect=responses), self.assertRaises(AssertionError):
                e10.route_absent(None, "/file")

    def test_pair_preserves_defaults_and_separates_serve_arguments(self):
        spec = dict(native_url="http://127.0.0.1:1/v1", timeout_max_seconds=3600, native_template_id="tpl-a",
                    default_user="ubuntu", shim_binary="/fixture/shim", process_mode="serve",
                    listen_ports={"adapter": 18084, "router": 18085})
        pair = e10.Pair(spec, "fixture", self.root)
        config = json.loads(pair.path.read_text())
        self.assertNotIn("timeout_default_seconds", config)
        self.assertNotIn("timeout_min_seconds", config)
        process = SimpleNamespace(poll=lambda: None, pid=42)
        with patch.object(e10.subprocess, "Popen", return_value=process) as start, \
                patch.object(e10, "http", return_value=(200, b"")) as health:
            pair.start("adapter")
            pair.start("router")
            self.assertEqual([call.args[1] for call in health.call_args_list],
                             [pair.urls[role] + "/healthz" for role in ("adapter", "router")])
        self.assertEqual(start.call_count, 1)
        args = start.call_args.args[0]
        self.assertEqual(args[1], "serve")
        self.assertEqual(args[-2:], ["--router-listen", "127.0.0.1:18085"])

        with patch.object(e10.subprocess, "Popen", return_value=process), \
                patch.object(e10, "http", return_value=(200, b"")), \
                patch.object(e10.time, "monotonic", side_effect=[0, 0, 9]), self.assertRaisesRegex(AssertionError, "timeout"):
            pair.start("adapter")
        self.assertEqual(pair.starts[-1]["role"], "router")
        self.assertFalse(pair.starts[-1]["ready"])

    def test_vmm_observer_is_read_only_and_failure_is_not_absence(self):
        self.native.spec["runtime_nodes"] = ["test-node"]
        uid = "00000000-0000-0000-0000-000000000001"
        for code, stderr in ((0, b""), (42, b""), (1, b""), (2, b""), (42, b"docker failure"), (0, b"failed")):
            result = SimpleNamespace(returncode=code, stderr=stderr)
            with patch.object(e10.subprocess, "run", return_value=result) as run:
                if stderr or code not in (0, 42):
                    with self.assertRaises(AssertionError):
                        self.native.vmm_absent("test-node", uid)
                else:
                    self.assertEqual(self.native.vmm_absent("test-node", uid), code == 0)
                self.assertEqual(run.call_args.args[0][:5], ["docker", "exec", "test-node", "sh", "-c"])
                self.assertIn('/comm', run.call_args.args[0][5])

    def test_native_clock_header_must_be_single_recent_and_fast(self):
        for dates, rtt in (([], 0), (["invalid"], 0), ([formatdate(0, usegmt=True)]*2, 0),
                           ([formatdate(5, usegmt=True)], 0), ([formatdate(0, usegmt=True)], .3)):
            with self.subTest(dates=dates, rtt=rtt), self.assertRaises(AssertionError):
                e10.clock_bounds(dates, 0, rtt, rtt)

    def test_remaining_lifetime_uses_return_time_and_bounds_native_clock(self):
        returned = {"wall": 100.25, "monotonic": 20.25}
        end = e10.datetime.fromtimestamp(340, e10.timezone.utc).isoformat()
        dates = [formatdate(102, usegmt=True)]
        result = e10.remaining_at_create_return(end, returned, dates, 102.1, 102.2, 22.1, 22.2)
        self.assertLessEqual(result["remaining_lifetime_at_create_return_lower_s"], 238.85)
        self.assertGreaterEqual(result["remaining_lifetime_at_create_return_lower_s"], 238.849)
        self.assertGreaterEqual(result["remaining_lifetime_at_create_return_upper_s"], 239.95)
        self.assertLessEqual(result["remaining_lifetime_at_create_return_upper_s"], 239.951)
        self.assertEqual(result["native_clock_sample_after_create_s"], 1.95)
        self.assertEqual(result["remaining_lifetime_estimate_reason"], "estimated_from_later_native_read")

    def test_remaining_lifetime_missing_or_unreliable_clock_is_only_a_diagnostic(self):
        end = e10.datetime.fromtimestamp(340, e10.timezone.utc).isoformat()
        returned = {"wall": 100.25, "monotonic": 20.25}
        for dates, sent, received, mono_sent, mono_received, reason in (
            ([], 102.1, 102.2, 22.1, 22.2, "native_date_unavailable"),
            (["private-invalid-date"], 102.1, 102.2, 22.1, 22.2, "native_clock_unreliable"),
            ([formatdate(102, usegmt=True)], 102.1, 102.5, 22.1, 22.5, "native_clock_unreliable"),
            ([formatdate(103, usegmt=True)], 103.1, 103.2, 22.1, 22.2, "native_clock_unreliable"),
        ):
            with self.subTest(reason=reason):
                result = e10.remaining_at_create_return(end, returned, dates, sent, received, mono_sent, mono_received)
                self.assertIsNone(result["remaining_lifetime_at_create_return_lower_s"])
                self.assertIsNone(result["remaining_lifetime_at_create_return_upper_s"])
                self.assertEqual(result["remaining_lifetime_estimate_reason"], reason)
                self.assertNotIn("private", json.dumps(result))

    def test_remaining_bounds_include_true_value_across_allowed_wall_clock_offsets(self):
        returned = {"wall": 100.25, "monotonic": 20.25}
        end = e10.datetime.fromtimestamp(340, e10.timezone.utc).isoformat()
        dates = [formatdate(102, usegmt=True)]
        for shift in (-.049, -.04, 0, .04, .049):
            with self.subTest(shift=shift):
                result = e10.remaining_at_create_return(end, returned, dates,
                    102.001 + shift, 102.011 + shift, 22.001, 22.011)
                self.assertEqual(result["remaining_lifetime_estimate_reason"], "estimated_from_later_native_read")
                self.assertLessEqual(result["remaining_lifetime_at_create_return_lower_s"], 239.75)
                self.assertGreaterEqual(result["remaining_lifetime_at_create_return_upper_s"], 239.75)
                self.assertLessEqual(result["remaining_lifetime_at_create_return_lower_s"], 238.751)
                self.assertGreaterEqual(result["remaining_lifetime_at_create_return_upper_s"], 239.761)
        for shift in (-.051, .051):
            result = e10.remaining_at_create_return(end, returned, dates,
                102.001 + shift, 102.011 + shift, 22.001, 22.011)
            self.assertIsNone(result["remaining_lifetime_at_create_return_lower_s"])
            self.assertIsNone(result["remaining_lifetime_at_create_return_upper_s"])
            self.assertEqual(result["remaining_lifetime_estimate_reason"], "native_clock_unreliable")


class OrchestrationTests(unittest.TestCase):
    """Local disposable state machine; never counts toward T1-T5 real evidence."""
    def exercise(self, *, compat_delete=204, broken_stream=False, first_failure=False, stalled_ttl=False,
                 restart_failure=False, cache_state="hot", loop_failure=None, early=False, unclaimed=False,
                 expiry_fault=None, skew=0, advance=0, raw_failure=None, first_date=True):
        clock, rows, calls = [0.0], {}, []
        self.events = []
        files, streams = {}, {}
        run = "e10-fixture"
        spec = dict(native_url="http://127.0.0.1:1/v1", context="kind-test", namespace="test", default_user="ubuntu",
                    cache_state=cache_state, runtime_nodes=["test-node"], timeout_max_seconds=3600)
        pair = SimpleNamespace(urls={"adapter": "http://127.0.0.1:2", "router": "http://127.0.0.1:3"},
                               env={"E10_ADAPTER_KEY": "fixture-key"}, restart_adapter=lambda: None)

        def active(ident):
            row = rows.get(ident)
            if not row or row["deleted"]:
                return False
            shift = advance if row["case"] in {"expiry", "lost"} else 0
            return clock[0] < row["end"] - shift or stalled_ttl and row["case"] == "lost"

        def allocate(case, ttl):
            ident = "sandbox-" + str(len(rows)+1)
            rows[ident] = dict(case=case, end=clock[0]+ttl, ttl=ttl, deleted=False)
            return ident

        def native_call(method, path, dates=None):
            self.events.append("native")
            ident = path.rsplit("/", 1)[1]
            row = rows[ident]
            if dates is not None and (first_date or row["case"] != "first"):
                offset = 4 if expiry_fault == "clock" and row["case"] == "expiry" else skew
                dates.append(formatdate(clock[0] + offset, usegmt=True))
            item = dict(id=ident, metadata={**native.metadata(row["case"]), "e2b-shim-adapter": run},
                        status={"state": "Running" if active(ident) else "Terminated"},
                        createdAt=e10.datetime.fromtimestamp(row["end"]-row["ttl"]+skew, e10.timezone.utc).isoformat(),
                        expiresAt=e10.datetime.fromtimestamp(row["end"]+skew, e10.timezone.utc).isoformat())
            if unclaimed and row["case"] == "first":
                item["metadata"] = {}
            if row["case"] == "expiry" and expiry_fault == "native" and 0 < row["end"] - clock[0] < 10:
                item["status"]["state"] = "Terminated"
            if method == "DELETE":
                row["deleted"] = True
                return 204, None
            return (404, None) if row["deleted"] else (200, item)

        def discover(case):
            if unclaimed and case == "first":
                return []
            matches = [native_call("GET", "/sandboxes/"+ident)[1] for ident, row in rows.items()
                       if not row["deleted"] and row["case"] == case]
            native.owned.update(item["id"] for item in matches)
            return matches

        def http(method, url, headers=None, data=None, timeout=10):
            self.events.append("http")
            parsed = urlsplit(url)
            if parsed.path in {"/files", "/process.Process/Start"}:
                ident = headers["E2b-Sandbox-Id"]
                if headers.get("X-Access-Token") != "token-" + ident:
                    return 401, b""
                if rows[ident]["case"] == "expiry" and 0 < rows[ident]["end"] - clock[0] < 10:
                    if expiry_fault == ("file" if method == "GET" else "command"):
                        return 404, b'{"code":404,"message":"Not Found"}'
                if active(ident) and method == "POST":
                    return 200, b'{"end":{}}'
                if active(ident):
                    return 200, files[ident, parse_qs(parsed.query)["path"][0]].encode()
                if rows[ident]["deleted"]:
                    return 404, b'{"code":404,"message":"Not Found"}'
                if expiry_fault == "stuck":
                    return 503, b'{"code":503,"message":"Service Unavailable"}'
                return 502, b'{"code":502,"message":"The sandbox was not found"}'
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
                if raw_failure and body["metadata"]["osep0027-case"] in {"raw-default", "raw-sixty"}:
                    if raw_failure == "status":
                        return 503, b"{}"
                    if raw_failure == "json":
                        return 201, b"{"
                    raise TimeoutError("private-diagnostic")
                ttl = body.get("timeout", 300)
                if "autoPause" in body or "Idempotency-Key" in headers or type(ttl) is not int or not 60 <= ttl <= 3600:
                    return 400, b"{}"
                ident = allocate(body["metadata"]["osep0027-case"], ttl)
                return 201, json.dumps({"sandboxID": ident}).encode()
            return 501, b"{}"

        events = self.events

        class SDK:
            @staticmethod
            def create(**opts):
                calls.append(opts)
                events.append("create-" + opts["metadata"]["osep0027-case"])
                ttl = opts.get("timeout", 300)
                if not 60 <= ttl <= 3600:
                    class InvalidArgumentException(Exception):
                        pass
                    raise InvalidArgumentException("fixture")
                case = opts["metadata"]["osep0027-case"]
                if case == "first":
                    clock[0] += 1.25
                    if loop_failure == "create":
                        class ServiceBusyException(Exception):
                            status_code = 503
                        raise ServiceBusyException("private-diagnostic")
                ident = allocate(case, ttl)
                if opts["api_url"].startswith("http://lost") or first_failure and case == "first":
                    raise OSError("fixture-response-lost-secret")

                def kill():
                    events.append("kill-" + case)
                    if case == "first" and loop_failure == "kill":
                        return False
                    was_alive = not rows[ident]["deleted"]
                    rows[ident]["deleted"] = True
                    if ident in streams and not broken_stream:
                        streams[ident].finished_at = clock[0] - (0.1 if early else 0)
                        streams[ident].finished.set()
                    return was_alive

                def read(path):
                    if case == "first":
                        events.append("read-" + path)
                        if loop_failure == "read":
                            return "truncated"
                    if restart_failure and path.endswith("-restart"):
                        raise OSError("fixture-serve-restart-503")
                    return files[ident, path]

                def command(cmd, **kwargs):
                    if "mkdir" in cmd:
                        events.append("mkdir")
                        self.assertIn("/home/ubuntu/e10-fixture", cmd)
                        return SimpleNamespace(stdout="755 ubuntu\n" if loop_failure == "directory" else "700 ubuntu\n",
                                               stderr="", exit_code=0)
                    events.append("command")
                    return SimpleNamespace(stdout="private-diagnostic" if loop_failure == "stdout" else "e10-first\nubuntu\n",
                                           stderr="private-diagnostic" if loop_failure == "stderr" else "",
                                           exit_code=1 if loop_failure == "exit" else 0)

                return SimpleNamespace(sandbox_id="invalid/id" if case == "first" and loop_failure == "id" else ident,
                    envd_api_url="http://127.0.0.1:3",
                    commands=SimpleNamespace(run=command),
                    connection_config=SimpleNamespace(sandbox_headers={"X-Access-Token": "token-"+ident,
                                                                       "E2b-Sandbox-Id": ident}),
                    files=SimpleNamespace(write=lambda path, data: files.__setitem__((ident, path), data), read=read), kill=kill)

        class FakeStream:
            def __init__(self, sandbox):
                self.ident, self.finished, self.details = sandbox.sandbox_id, Event(), {}
                streams[self.ident] = self

            def closed(self, trigger=None, *, uncertainty=0, detail=None):
                assert not broken_stream and not active(self.ident)
                row = rows[self.ident]
                end = row["end"] + (-5 if early else .25) if row["case"] == "expiry" else clock[0]
                detail = {} if detail is None else detail
                detail.update(close_after_trigger_s=end - trigger)
                assert 0 <= end - trigger <= 10 - uncertainty
                return detail

        @contextmanager
        def relay(*args):
            yield "http://lost/compat/e2b", {"requests": 1, "upstream_status": 201}

        def sleep(seconds):
            clock[0] += 1 if expiry_fault == "coarse" and seconds == .875 else seconds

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
                    patch.object(native, "vmm_absent", side_effect=lambda node, u:
                                 not (loop_failure == "release" and u == uid("sandbox-1"))
                                 and not (expiry_fault == "physical" and rows["sandbox-"+str(int(u[-12:]))]["case"] == "expiry")
                                 and not active("sandbox-"+str(int(u[-12:])))), \
                    patch.object(e10, "lost_response_relay", relay), patch.object(e10, "Stream", FakeStream), \
                    patch.object(e10.time, "time", side_effect=lambda: clock[0]), \
                    patch.object(e10.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(e10.time, "sleep", side_effect=sleep):
                e10.functional(spec, results, pair, native, SDK)
            return results.data, calls, rows

    def test_sdk_first_before_raw_requests_and_no_wait_before_command(self):
        for state in ("hot", "cold"):
            with self.subTest(state=state):
                data, calls, rows = self.exercise(cache_state=state)
                self.assertEqual(self.events[:2], ["create-first", "command"])
                self.assertLess(self.events.index("read-/home/ubuntu/e10-fixture/roundtrip.txt"), self.events.index("kill-first"))
                self.assertLess(self.events.index("kill-first"), self.events.index("http"))
                self.assertEqual(rows["sandbox-1"]["case"], "first")
                self.assertEqual(calls[0]["retries"], 0)
                budget = 190 if state == "cold" else 60
                self.assertEqual(calls[0]["request_timeout"], budget)
                self.assertEqual(calls[0]["timeout"], 300)
                self.assertTrue(all(call["request_timeout"] == 60 and call["retries"] == 0 for call in calls[1:]))
                self.assertEqual(calls[0]["api_url"], "http://127.0.0.1:2/compat/e2b")
                self.assertEqual(calls[0]["sandbox_url"], "http://127.0.0.1:3")
                case = data["cases"]["first-sdk-loop"]
                self.assertEqual(case["result"], "PASS")
                self.assertEqual(case["create_elapsed_s"], 1.25)
                self.assertEqual(case["sdk_request_timeout_s"], budget)
                self.assertEqual(case["requested_lifetime_s"], 300)
                self.assertEqual(case["create_returned_wall_s"], 1.25)
                self.assertEqual(case["create_returned_monotonic_s"], 1.25)
                self.assertEqual(case["remaining_lifetime_estimate_reason"], "estimated_from_later_native_read")
                self.assertEqual(case["remaining_lifetime_at_create_return_lower_s"], 299.25)
                self.assertEqual(case["remaining_lifetime_at_create_return_upper_s"], 300.25)
                self.assertEqual(case["native_clock_sample_after_create_s"], 0)
                self.assertEqual(case["cache_state"], state)
                self.assertEqual(case["exit_code"], 0)
                self.assertTrue(case["vmm_absent"] and case["runtime_uid_paths_absent"])
                self.assertEqual(data["cases"]["raw-default"]["cache_state"], "unclassified")
                self.assertEqual(data["cases"]["stdout-stderr"]["result"], "NOT_RUN")
                self.assertEqual(data["cases"]["text"]["result"], "NOT_RUN")

    def test_missing_date_retains_original_first_loop_verdict_and_order(self):
        data, _, _ = self.exercise(cache_state="cold", first_date=False)
        case = data["cases"]["first-sdk-loop"]
        self.assertEqual(case["result"], "PASS")
        self.assertEqual(case["remaining_lifetime_estimate_reason"], "native_date_unavailable")
        self.assertIsNone(case["remaining_lifetime_at_create_return_lower_s"])
        self.assertIsNone(case["remaining_lifetime_at_create_return_upper_s"])
        self.assertEqual(self.events[:2], ["create-first", "command"])

    def test_sdk_return_clocks_survive_invalid_returned_id_without_a_command(self):
        data, calls, _ = self.exercise(cache_state="cold", loop_failure="id")
        case = data["cases"]["first-sdk-loop"]
        self.assertEqual((case["result"], case["step"]), ("FAIL", "create"))
        self.assertEqual(case["remaining_lifetime_estimate_reason"], "post_command_native_observation_not_reached")
        self.assertEqual(case["create_returned_wall_s"], 1.25)
        self.assertEqual(case["create_returned_monotonic_s"], 1.25)
        self.assertEqual(case["create_elapsed_s"], 1.25)
        self.assertIsNone(case["remaining_lifetime_at_create_return_lower_s"])
        self.assertIsNone(case["remaining_lifetime_at_create_return_upper_s"])
        self.assertEqual(self.events[:2], ["create-first", "http"])
        self.assertEqual(sum(call["metadata"]["osep0027-case"] == "first" for call in calls), 1)
        self.assertNotIn("invalid/id", json.dumps(data))

    def test_failed_first_loop_keeps_stage_and_cannot_relabel_later_allocations(self):
        for fault, step in (("create", "create"), ("stdout", "command"), ("stderr", "command"), ("exit", "command"),
                            ("directory", "directory"), ("read", "read"), ("kill", "kill"), ("release", "release")):
            with self.subTest(fault=fault):
                data, calls, rows = self.exercise(loop_failure=fault, cache_state="cold")
                self.assertEqual(data["first_failure"]["case"], "first-sdk-loop")
                case = data["cases"]["first-sdk-loop"]
                self.assertEqual((case["result"], case["step"], case["cache_state"]), ("FAIL", step, "cold"))
                self.assertEqual(case["create_elapsed_s"], 1.25)
                if fault == "create":
                    self.assertEqual(case["http"], 503)
                    self.assertEqual(case["remaining_lifetime_estimate_reason"], "create_not_returned")
                    self.assertNotIn("create_returned_wall_s", case)
                elif step == "command":
                    self.assertEqual(case["remaining_lifetime_estimate_reason"], "post_command_native_observation_not_reached")
                    self.assertIsNone(case["remaining_lifetime_at_create_return_lower_s"])
                self.assertEqual(self.events.count("create-first"), 1)
                self.assertNotIn("private-diagnostic", json.dumps(data))
                self.assertEqual(data["cases"]["raw-default"]["cache_state"], "unclassified")
                self.assertEqual(data["cases"]["native-delete"]["result"], "PASS")
                self.assertEqual(data["cases"]["operator-cleanup"]["result"], "PASS")
                self.assertTrue(all(row["deleted"] for row in rows.values()))

    def test_real_omission_native_default_and_full_raw_sdk_boundaries(self):
        data, calls, rows = self.exercise()
        default = next(opts for opts in calls if opts["metadata"]["osep0027-case"] == "sdk-default")
        self.assertNotIn("timeout", default)
        for case in ("raw-default", "sdk-default", "raw-sixty", "sdk-sixty", "raw-null", "raw-bool", "raw-float",
                     "raw-string", "raw-negative", "raw-zero", "raw-one", "raw-59", "raw-above-limit",
                     "sdk-zero", "sdk-one", "sdk-59", "sdk-above-limit", "repeat-delete"):
            self.assertEqual(data["cases"][case]["result"], "PASS", (case, data["cases"][case]))
        self.assertEqual(data["cases"]["sdk-default"]["native_interval_s"], 300)
        self.assertEqual(data["cases"]["sdk-zero"]["sdk_error_type"], "InvalidArgumentException")
        self.assertNotIn("error_type", data["cases"]["sdk-zero"])
        self.assertEqual(data["cases"]["tls-sdk"]["result"], "NOT_RUN")
        self.assertEqual(data["cases"]["permissions"]["result"], "NOT_RUN")
        self.assertEqual(data["cases"]["lost-response-product-cleanup"]["owner"], "native_finite_ttl")
        self.assertTrue(data["cases"]["lost-response-product-cleanup"]["cr_retained"])
        self.assertTrue(all(row["deleted"] for row in rows.values()))
        self.assertEqual(sum(data["coverage"]["T3"].values()), len(data["denominator"]["T3"]))
        self.assertEqual(data["result"], "NOT_RUN")

    def test_unclaimed_response_is_reported_without_deleting_foreign_object(self):
        data, _, rows = self.exercise(unclaimed=True)
        cleanup = data["cases"]["operator-cleanup"]
        self.assertEqual(cleanup["result"], "FAIL")
        self.assertEqual(cleanup["unclaimed_candidate_ids"], ["sandbox-1"])
        self.assertFalse(rows["sandbox-1"]["deleted"])

    def test_premature_stream_close_and_expiry_time_origin(self):
        cases = self.exercise(early=True)[0]["cases"]
        self.assertEqual(cases["expiry-stream-close"]["result"], "FAIL")
        self.assertLess(cases["expiry-stream-close"]["close_after_trigger_s"], 0)
        self.assertEqual(cases["sdk-delete-synchronous-close"]["result"], "FAIL")
        self.assertEqual(cases["expiry"]["convergence_s"], 0)
        self.assertEqual(cases["expiry-route"]["observations"][0]["after_trigger_s"], 0)

    def test_premature_termination_route_denial_and_clock_skew_are_not_expiry(self):
        for fault, reason in (("native", "premature native termination"), ("file", "premature file denial"),
                              ("command", "premature command denial"), ("clock", "native clock offset")):
            with self.subTest(fault=fault):
                cases = self.exercise(expiry_fault=fault)[0]["cases"]
                self.assertEqual(cases["expiry"]["result"], "FAIL")
                self.assertEqual(cases["expiry"]["reason"], reason)
                self.assertEqual(cases["expiry-route"]["result"], "NOT_RUN")
                self.assertEqual(cases["operator-cleanup"]["result"], "PASS")

    def test_no_observation_when_the_date_interval_stays_too_wide(self):
        expiry = self.exercise(expiry_fault="coarse")[0]["cases"]
        self.assertEqual(expiry["expiry"]["reason"], "native clock uncertainty")
        self.assertEqual(expiry["expiry-route"]["result"], "NOT_RUN")

    def test_offsets_bound_expiry_and_lost_response_reclamation(self):
        for skew in (-.5, .5):
            with self.subTest(skew=skew):
                cases = self.exercise(skew=skew)[0]["cases"]
                for name in ("expiry", "lost-response-product-cleanup"):
                    row = cases[name]
                    self.assertEqual(row["result"], "PASS", row)
                    self.assertLessEqual(row["clock"]["min_offset_s"], skew)
                    self.assertGreaterEqual(row["clock"]["max_offset_s"], skew)
                    self.assertLessEqual(row["clock"]["uncertainty_s"], .25)
                    self.assertLessEqual(row["convergence_upper_s"], 30)
                self.assertEqual(cases["expiry-route"]["result"], "PASS")
                self.assertEqual(cases["expiry-stream-close"]["result"], "PASS")

    def test_early_or_ambiguous_termination_cannot_pass_with_skew(self):
        for skew in (-.5, .5):
            for advance in (.25, .08):
                with self.subTest(skew=skew, advance=advance):
                    cases = self.exercise(skew=skew, advance=advance)[0]["cases"]
                    for name in ("expiry", "lost-response-product-cleanup"):
                        self.assertEqual(cases[name]["result"], "FAIL", cases[name])
                        self.assertIn("terminal", cases[name]["reason"])
                    self.assertEqual(cases["expiry-route"]["result"], "NOT_RUN")
                    self.assertEqual(cases["operator-cleanup"]["result"], "PASS")

    def test_expiry_stream_recorded_despite_failed_physical_release(self):
        for broken in (False, True):
            with self.subTest(broken=broken):
                cases = self.exercise(expiry_fault="physical", broken_stream=broken)[0]["cases"]
                self.assertEqual(cases["expiry"]["result"], "FAIL")
                self.assertIn("deadline", cases["expiry"]["reason"])
                self.assertEqual(cases["expiry-route"]["result"], "PASS")
                self.assertEqual(cases["expiry-stream-close"]["result"], "FAIL" if broken else "PASS")
                self.assertEqual(cases["expiry-record-cleanup"]["result"], "NOT_RUN")
                self.assertEqual(cases["operator-cleanup"]["result"], "PASS")

    def test_unconfirmed_route_fails_without_hiding_physical_release(self):
        cases = self.exercise(expiry_fault="stuck")[0]["cases"]
        self.assertEqual(cases["expiry-route"]["result"], "FAIL")
        self.assertEqual(cases["expiry"]["result"], "PASS")
        self.assertEqual(cases["expiry-record-cleanup"]["result"], "PASS")

    def test_timely_expiry_and_release_observations(self):
        cases = self.exercise()[0]["cases"]
        expiry = cases["expiry"]
        self.assertEqual(expiry["result"], "PASS")
        self.assertGreater(expiry["live_samples"], 50)
        self.assertLess(expiry["last_live_before_s"], 2)
        self.assertLessEqual(expiry["clock"]["max_offset_s"], 1.25)
        self.assertEqual(cases["expiry-route"]["confirmed_missing_s"], 0)
        for key in ("first-sdk-loop", "native-delete-release", "sdk-delete-release"):
            row = cases[key]
            self.assertLessEqual(row["first_observation_after_trigger_s"], row["confirmed_release_after_trigger_s"])

    def test_path_families_requires_real_non_v2_delete(self):
        data, _, rows = self.exercise(compat_delete=501)
        self.assertEqual(data["cases"]["raw-default"]["result"], "PASS")
        self.assertEqual(data["cases"]["path-families"]["result"], "FAIL")
        self.assertEqual(data["cases"]["path-families"]["delete_http"], 501)
        self.assertEqual(data["cases"]["external-receipts"]["result"], "NOT_RUN")
        self.assertEqual(data["cases"]["external-receipts"]["receipt_count"], 0)
        self.assertTrue(all(row["deleted"] for row in rows.values()))

    def test_raw_create_failures_retain_only_returned_http_status(self):
        for fault, expected in (("status", 503), ("json", 201), ("response", None)):
            with self.subTest(fault=fault):
                data, _, _ = self.exercise(raw_failure=fault)
                for name in ("raw-default", "raw-sixty"):
                    row = data["cases"][name]
                    self.assertEqual(row["result"], "FAIL")
                    if expected is None:
                        self.assertNotIn("http", row)
                    else:
                        self.assertEqual(row["http"], expected)
                    self.assertNotIn("private-diagnostic", json.dumps(row))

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
