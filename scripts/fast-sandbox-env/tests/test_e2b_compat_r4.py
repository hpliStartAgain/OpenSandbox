# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
"""Offline R4 wiring/observation fixtures. No real shim, SDK, IPC RPC or cluster."""
import importlib.util
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import pwd
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("e10_r4", ROOT / "verify/e2b-compat.py")
e10 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(e10)


class RouteFixtures(unittest.TestCase):
    def observe(self, statuses, native, **kwargs):
        clock, detail = [0.0], {}
        def next_http(*args):
            return statuses.pop(0) if len(statuses) > 1 else statuses[0], b""
        with patch.object(e10, "public_file", side_effect=next_http), \
                patch.object(e10.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(e10.time, "sleep", side_effect=lambda value: clock.__setitem__(0, clock[0]+value)):
            try:
                e10.route_absent(None, "/existing-file", native_observer=native, details=detail, **kwargs)
            except AssertionError:
                return False, detail
        return True, detail

    def test_hot17_503_and_confirmed_native_absence_is_denial_not_route_404(self):
        passed, detail = self.observe([503], lambda: {"native_http": 404, "native_state": "ABSENT"})
        self.assertTrue(passed)
        self.assertEqual(detail["final_http"], 503)
        self.assertEqual(detail["access_revocation"], "CONFIRMED")
        self.assertEqual(detail["route_absence"], "UNKNOWN")
        self.assertEqual(detail["native_state"], "ABSENT")
        self.assertNotIn("deletion_complete", detail)

    def test_generic_503_never_means_deleted_and_keeps_samples_on_failure(self):
        passed, detail = self.observe([503], lambda: {"native_http": 503, "native_state": "UNKNOWN"})
        self.assertFalse(passed)
        self.assertEqual(detail["access_revocation"], "UNKNOWN")
        self.assertEqual(detail["native_state"], "UNKNOWN")
        self.assertGreater(len(detail["observations"]), 1)
        self.assertTrue(all(row["http"] == 503 for row in detail["observations"]))

    def test_shared_confirmed_close_can_reject_while_native_state_is_unknown(self):
        passed, detail = self.observe([503], lambda: {"native_http": 503, "native_state": "UNKNOWN"}, admission_closed=True)
        self.assertTrue(passed)
        self.assertEqual(detail["native_state"], "UNKNOWN")
        self.assertEqual(detail["denial_basis"], "confirmed_admission_close")
        self.assertEqual(detail["route_absence"], "UNKNOWN")

    def test_native_absence_cannot_make_a_readable_file_pass(self):
        passed, detail = self.observe([200], lambda: {"native_http": 404, "native_state": "ABSENT"})
        self.assertFalse(passed)
        self.assertEqual(detail["final_http"], 200)
        self.assertEqual(detail["access_revocation"], "UNKNOWN")

    def test_503_to_404_retains_transition_and_native_uncertainty(self):
        passed, detail = self.observe([503, 404], lambda: {"native_http": 200, "native_state": "PRESENT"})
        self.assertTrue(passed)
        self.assertEqual([row["http"] for row in detail["observations"]], [503, 404])
        self.assertEqual(detail["route_absence"], "CONFIRMED")
        self.assertEqual(detail["native_state"], "PRESENT")

    def test_observer_failure_is_explicit_and_interrupt_still_propagates(self):
        def unavailable():
            raise OSError("private-signed-url-not-for-evidence")
        passed, detail = self.observe([503], unavailable)
        self.assertFalse(passed)
        self.assertEqual(detail["native_state"], "UNKNOWN")
        self.assertEqual(detail["observations"][0]["observer_error_type"], "OSError")
        self.assertNotIn("private-signed", json.dumps(detail))
        with self.assertRaises(e10.RunInterrupted):
            self.observe([503], lambda: (_ for _ in ()).throw(e10.RunInterrupted("stop")))


class ProcessFixtures(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="r4-", dir=Path("/tmp").resolve())
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = tempfile.TemporaryDirectory(prefix="r4-src-", dir=Path("/tmp").resolve())
        self.addCleanup(self.source.cleanup)
        binary = Path(self.source.name) / "shim"
        binary.write_text("fixture-only-not-executed")
        binary.chmod(0o500)
        identity = pwd.getpwuid(os.geteuid())
        if os.geteuid() == 0:
            # Synthetic NSS identity for offline launch mocks, no OS account is created.
            identity = SimpleNamespace(pw_uid=12345, pw_gid=12345)
            nss = patch.object(e10.pwd, "getpwuid", return_value=identity)
            nss.start()
            self.addCleanup(nss.stop)
        self.spec = dict(native_url="http://127.0.0.1:1/v1", timeout_max_seconds=3600,
                         native_template_id="tpl-a", default_user="ubuntu", shim_binary=str(binary),
                         shim_sha256=e10.digest(binary), process_mode="separate", admission_ipc=True,
                         process_identity={"uid":identity.pw_uid, "gid":identity.pw_gid, "trust":"dedicated"})
        group_list = patch.object(e10.os, "getgroups", return_value=[identity.pw_gid])
        group_list.start()
        self.addCleanup(group_list.stop)
        self.env = patch.dict(os.environ, E10_NATIVE_API_KEY="fixture-native")
        self.env.start()
        self.addCleanup(self.env.stop)

    def pair(self):
        return e10.Pair(self.spec, "e10-fixture", self.root)

    def fake_socket(self, pair):
        pair.admission_dir.mkdir(mode=0o700)
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(pair.admission_dir / "admission.sock"))
        (pair.admission_dir / "admission.sock").chmod(0o600)
        if os.geteuid() == 0:
            os.chown(pair.admission_dir, pair.uid, pair.gid)
            os.chown(pair.admission_dir / "admission.sock", pair.uid, pair.gid)
        self.addCleanup(sock.close)

    def test_split_flags_router_first_and_adapter_restart_keeps_router(self):
        pair = self.pair()
        self.fake_socket(pair)
        children = [SimpleNamespace(poll=lambda: None, pid=1), SimpleNamespace(poll=lambda: None, pid=2),
                    SimpleNamespace(poll=lambda: None, pid=3)]
        with patch.object(e10.subprocess, "Popen", side_effect=children) as start, \
                patch.object(e10, "http", return_value=(200,b"")), patch.object(e10, "stop") as stop:
            pair.start_all()
            router = pair.processes["router"]
            pair.restart_adapter()
        self.assertEqual([call.args[0][1] for call in start.call_args_list], ["router", "adapter", "adapter"])
        self.assertIs(pair.processes["router"], router)
        self.assertEqual(stop.call_args.args[0].pid, 2)
        for call in start.call_args_list:
            self.assertEqual(call.args[0][-2:], ["--admission-dir", str(pair.admission_dir)])
            self.assertEqual(call.kwargs["cwd"], str(pair.path.parent))
        self.assertEqual(pair.path.stat().st_mode & 0o777, 0o400)
        self.assertEqual(pair.binary.stat().st_mode & 0o777, 0o500)

    def test_ipc_adapter_cannot_start_first_and_socket_rules_are_not_relaxed(self):
        pair = self.pair()
        with patch.object(e10.subprocess, "Popen") as start, self.assertRaises(AssertionError):
            pair.start("adapter")
        start.assert_not_called()
        self.fake_socket(pair)
        pair.processes["router"] = SimpleNamespace(poll=lambda: None)
        (pair.admission_dir / "admission.sock").chmod(0o666)
        with patch.object(e10.subprocess, "Popen") as start, self.assertRaises(AssertionError):
            pair.start("adapter")
        start.assert_not_called()

    def test_changed_or_expired_identity_cannot_launch(self):
        pair = self.pair()
        with patch.object(e10,"process_identity",return_value=(pair.uid+1,pair.gid)), \
                patch.object(e10.subprocess,"Popen") as start, self.assertRaises(AssertionError):
            pair.start("router")
        start.assert_not_called()

    def test_legacy_separate_and_serve_flags_remain_unchanged(self):
        for mode in ("separate", "serve"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="r4-", dir=Path("/tmp").resolve()) as temp:
                spec = dict(self.spec, admission_ipc=False, process_mode=mode,
                            listen_ports={"adapter":18084,"router":18085})
                pair = e10.Pair(spec,"e10-fixture",Path(temp))
                with patch.object(e10.subprocess,"Popen",return_value=SimpleNamespace(poll=lambda:None)) as start, \
                        patch.object(e10,"http",return_value=(200,b"")):
                    pair.start_all()
                args = [call.args[0] for call in start.call_args_list]
                self.assertEqual([row[1] for row in args], ["adapter","router"] if mode=="separate" else ["serve"])
                self.assertFalse(any("--admission-dir" in row for row in args))

    def test_identity_is_explicit_dedicated_ordinary_and_root_drops_groups(self):
        for identity in ({"uid":0,"gid":0,"trust":"dedicated"},
                         {"uid":True,"gid":20,"trust":"dedicated"},
                         {"uid":501,"gid":20,"trust":"shared"}):
            with self.subTest(identity=identity), self.assertRaises(AssertionError):
                e10.process_identity(dict(self.spec,process_identity=identity))
        with self.assertRaises(AssertionError):
            e10.process_identity({})
        pair = self.pair()
        with patch.object(e10.os,"geteuid",return_value=0), \
                patch.object(e10.subprocess,"Popen",return_value=SimpleNamespace(poll=lambda:None)) as start, \
                patch.object(e10,"http",return_value=(200,b"")):
            pair.spec["admission_ipc"] = False
            pair.start("router")
        self.assertEqual(start.call_args.kwargs["user"], self.spec["process_identity"]["uid"])
        self.assertEqual(start.call_args.kwargs["group"], self.spec["process_identity"]["gid"])
        self.assertEqual(start.call_args.kwargs["extra_groups"], [])

    def test_unprivileged_launcher_has_only_the_dedicated_group(self):
        ident = self.spec["process_identity"]
        with patch.object(e10.os, "geteuid", return_value=ident["uid"]), patch.object(e10.os, "getegid", return_value=ident["gid"]):
            for groups in ([], [ident["gid"]]):
                with self.subTest(groups=groups), patch.object(e10.os, "getgroups", return_value=groups):
                    self.assertEqual(e10.process_identity(self.spec), (ident["uid"], ident["gid"]))
            with patch.object(e10.os, "getgroups", return_value=[ident["gid"], ident["gid"] + 1]), self.assertRaisesRegex(AssertionError, "supplementary"):
                e10.process_identity(self.spec)

    def test_normal_cli_entry_uses_pair_start_all_and_preserves_95_cases(self):
        spec = dict(self.spec, audit_files=[self.spec["shim_binary"]])
        path = self.root / "spec.json"
        path.write_text(json.dumps(spec))
        owned = SimpleNamespace(start_all=unittest.mock.Mock(), close=unittest.mock.Mock())
        with patch.dict(os.environ, E2B_COMPAT_VERIFY="1"), patch.dict(sys.modules, e2b=SimpleNamespace(Sandbox=object())), \
                patch.object(e10, "preflight"), patch.object(e10, "Pair", return_value=owned), \
                patch.object(e10, "functional") as functional, patch.object(e10.signal, "signal"), \
                patch.object(e10.signal, "alarm"), patch.object(e10.os, "umask"), redirect_stdout(io.StringIO()):
            code = e10.main(["--spec",str(path),"--output",str(self.root/"output")])
        self.assertEqual(code, 2)
        owned.start_all.assert_called_once()
        owned.close.assert_called_once()
        self.assertTrue(functional.call_args.kwargs["cleanup_alarm"])
        result = json.loads((self.root/"output/results.json").read_text())
        self.assertEqual(len(result["cases"]), 95)

    def test_normal_cli_rejects_missing_identity_before_launch_or_network(self):
        spec = dict(self.spec)
        del spec["process_identity"]
        path = self.root / "spec.json"
        path.write_text(json.dumps(spec))
        with patch.dict(os.environ, E2B_COMPAT_VERIFY="1"), patch.object(e10.platform,"system",return_value="Linux"), \
                patch.object(e10.platform,"machine",return_value="x86_64"), patch.object(e10.os,"access",return_value=True), \
                patch.object(e10,"version",return_value=e10.SDK_VERSION), patch.object(e10,"Pair") as pair, \
                patch.object(e10,"http",side_effect=AssertionError("network forbidden")) as network, \
                patch.object(e10.signal,"signal"), patch.object(e10.signal,"alarm"), \
                patch.object(e10.os,"umask"), redirect_stdout(io.StringIO()):
            self.assertEqual(e10.main(["--spec",str(path),"--output",str(self.root/"output")]),1)
        pair.assert_not_called()
        network.assert_not_called()
        result = json.loads((self.root/"output/results.json").read_text())
        self.assertEqual(result["cases"]["preflight"]["result"],"FAIL")

    def test_native_existence_requires_uid_and_authoritative_terminal_state(self):
        native = e10.Native(self.spec, "e10-fixture")
        ident, uid = "sandbox-a", "original"
        item = dict(id=ident, metadata={**native.metadata("expiry"), "e2b-shim-adapter":"e10-fixture"},
                    status={"state":"Terminated"})
        cr = {"metadata":{"uid":uid}, "status":{"runtime":{"state":"Stopped"}}}
        with patch.object(native,"call",return_value=(200,item)), patch.object(native,"cr_observation",return_value=cr):
            self.assertEqual(native.existence(ident,uid)["native_state"],"TERMINATED")
            item["status"]["state"] = "Failed"
            self.assertEqual(native.existence(ident,uid)["native_state"],"UNKNOWN")
            with self.assertRaises(AssertionError):
                native.existence(ident,"replacement")
        with patch.object(native,"call",return_value=(404,None)), patch.object(native,"cr_observation",return_value=None):
            self.assertEqual(native.existence(ident,uid)["native_state"],"ABSENT")


if __name__ == "__main__":
    unittest.main()
