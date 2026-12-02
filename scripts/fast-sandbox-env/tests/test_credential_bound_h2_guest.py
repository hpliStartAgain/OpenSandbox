# Copyright 2026 The OpenSandbox Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Exercise the guest H2 client against a loopback TLS peer with a disposable CA."""

import importlib.util
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_credential_bound_helpers import CLIENT_PY, HAVE_OPENSSL, der_sha256, make_pki, wait_json

HAVE_H2 = importlib.util.find_spec("h2") is not None
if HAVE_H2:
    import h2.config
    import h2.connection
    import h2.events


@unittest.skipUnless(HAVE_OPENSSL and HAVE_H2, "openssl and python3-h2 required")
class GuestH2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.root = Path(root.name)
        cls.ca, cls.leaf, cls.key = make_pki(root.name, "guest-h2")
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cls.leaf, cls.key)
        cls.context.set_alpn_protocols(["h2"])

    def launch(self, listener, mode, tag):
        directory = self.root / tag
        proc = subprocess.Popen([sys.executable, CLIENT_PY, mode, "--dir", str(directory),
                                 "--host", "echo.test", "--ip", "127.0.0.1",
                                 "--port", str(listener.getsockname()[1]), "--cafile", self.ca,
                                 "--tag", tag, "--wait-timeout", "5", "--request-timeout", "5"])
        self.addCleanup(proc.wait, 5)
        self.addCleanup(proc.kill)
        return proc, directory

    def start(self, mode, tag):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(5)
            proc, directory = self.launch(listener, mode, tag)
            raw, _ = listener.accept()
        raw.settimeout(5)
        tls = self.context.wrap_socket(raw, server_side=True)
        self.addCleanup(tls.close)
        self.assertEqual(tls.selected_alpn_protocol(), "h2")
        server = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
        server.initiate_connection()
        tls.sendall(server.data_to_send())
        return proc, directory, tls, server

    def respond(self, tls, server, tag, seq):
        while True:
            data = tls.recv(16384)
            self.assertTrue(data, "guest disconnected before sending its request")
            for event in server.receive_data(data):
                if isinstance(event, h2.events.RequestReceived):
                    headers = dict(event.headers)
                    self.assertEqual(headers[b":path"], ("/cbv?tag=%s&seq=%d" % (tag, seq)).encode())
                    self.assertEqual(headers[b":authority"], b"echo.test")
                    self.assertNotIn(b"x-api-key", headers)
                    self.assertNotIn(b"authorization", headers)
                    self.assertEqual(event.stream_id, 2 * seq - 1)
                    server.send_headers(event.stream_id, [(b":status", b"200")])
                    server.send_data(event.stream_id, json.dumps({"tag": tag, "cred": "absent"}).encode(),
                                     end_stream=True)
                    tls.sendall(server.data_to_send())
                    return

    def first(self, mode, tag):
        proc, directory, tls, server = self.start(mode, tag)
        self.respond(tls, server, tag, 1)
        first = wait_json(directory / "r1.json", timeout=5)
        self.assertTrue(first["ok"] and first["verified"], first)
        self.assertEqual(first["leaf_sha256"], der_sha256(self.leaf))
        self.assertEqual(first["alpn"], "h2")
        self.assertEqual(first["last"]["stream_id"], 1)
        return proc, directory, tls, server, first

    def test_independent_peers_observe_overlapping_stream_one_goaway_and_sibling_stream_three(self):
        proc_a, dir_a, tls_a, server_a, a = self.first("h2-goaway", "guest-a")
        proc_b, dir_b, tls_b, server_b, b = self.first("h2-continue", "guest-b")
        self.assertNotEqual(a["socket_id"], b["socket_id"])
        self.assertFalse((dir_a / "r2.json").exists())
        server_a.close_connection(error_code=0, last_stream_id=1)
        tls_a.sendall(server_a.data_to_send())
        self.assertEqual(proc_a.wait(5), 0)
        retired = wait_json(dir_a / "r2.json", timeout=5)
        self.assertTrue(retired["ok"], retired)
        self.assertEqual(retired["goaway"], {"error_code": 0, "last_stream_id": 1})
        self.assertFalse((dir_b / "r2.json").exists())
        (dir_b / "go").touch()
        self.respond(tls_b, server_b, "guest-b", 2)
        self.assertEqual(proc_b.wait(5), 0)
        continued = wait_json(dir_b / "r2.json", timeout=5)
        self.assertTrue(continued["ok"], continued)
        self.assertEqual(continued["last"]["stream_id"], 3)
        self.assertEqual(continued["last"]["origin"]["tag"], "guest-b")
        for before, after in ((a, retired), (b, continued)):
            self.assertEqual(after["connects"], 1)
            self.assertEqual(before["socket_id"], after["socket_id"])
            self.assertEqual(before["local_port"], after["local_port"])

    def test_h1_only_peer_fails_before_the_first_request(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.leaf, self.key)
        ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(5)
            proc, directory = self.launch(listener, "h2-goaway", "h1-only")
            raw, _ = listener.accept()
            raw.settimeout(5)
            with ctx.wrap_socket(raw, server_side=True) as tls:
                self.assertIsNone(tls.selected_alpn_protocol())
                self.assertEqual(tls.recv(1024), b"")
        self.assertEqual(proc.wait(5), 3)
        result = wait_json(directory / "r1.json", timeout=5)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["kind"], "h2_not_negotiated")

    def test_eof_is_not_a_goaway(self):
        proc, directory, tls, _, _ = self.first("h2-goaway", "eof")
        tls.close()
        self.assertEqual(proc.wait(5), 3)
        result = wait_json(directory / "r2.json", timeout=5)
        self.assertFalse(result["ok"])
        self.assertTrue(result["closed_by_peer"])
        self.assertNotIn("goaway", result)

    def test_wrong_goaway_code_or_last_stream_fails(self):
        for code, last in [(1, 1), (0, 0)]:
            with self.subTest(code=code, last=last):
                proc, directory, tls, server, _ = self.first("h2-goaway", "wrong-%d-%d" % (code, last))
                server.close_connection(error_code=code, last_stream_id=last)
                tls.sendall(server.data_to_send())
                self.assertEqual(proc.wait(5), 3)
                result = wait_json(directory / "r2.json", timeout=5)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["kind"], "unexpected_goaway")
                self.assertEqual(result["goaway"], {"error_code": code, "last_stream_id": last})
