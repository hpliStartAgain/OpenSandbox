"""Loopback wire fixtures using the real SDK/backend; no cluster or credentials."""

import json
import os
import struct
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from protobuf import Oneof
from e2b.envd.process import process_pb as pb

SCRIPT = Path(__file__).with_name("main.py")
SECRET = "fixture-private-marker"
SANDBOX_ID = "e18-fixture-001"
COMMAND = "printf 'osep0027-framework: %s\\n' \"$((2 + 3))\""


def envelope(message, flags=0):
    data = message if isinstance(message, bytes) else message.to_json().encode()
    return struct.pack(">BI", flags, len(data)) + data


class WireFixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def respond(self, status, body, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_request(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)
            body = b"".join(chunks)
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.calls.append((self.command, self.path, self.request_version, body))
        if self.server.failure == self.path:
            self.respond(503, json.dumps({"code": 503, "message": SECRET + " http://private.invalid"}).encode())
        elif self.path == "/v2/sandboxes":
            self.respond(201, json.dumps({
                "templateID": "fixture", "sandboxID": SANDBOX_ID,
                "clientID": "fixture", "envdVersion": "0.8.0", "envdAccessToken": SECRET,
                "domain": "fixture.invalid",
            }).encode())
        elif self.path == "/process.Process/Start":
            request = pb.StartRequest.from_json(body[5:])
            self.server.command_request = request
            data = b"".join([
                envelope(pb.StartResponse(event=pb.ProcessEvent(event=Oneof("start", pb.ProcessEvent.StartEvent(pid=42))))),
                envelope(pb.StartResponse(event=pb.ProcessEvent(event=Oneof("data", pb.ProcessEvent.DataEvent(output=Oneof("stdout", b"osep0027-framework: 5\n")))))),
                envelope(pb.StartResponse(event=pb.ProcessEvent(event=Oneof("end", pb.ProcessEvent.EndEvent(exit_code=0, exited=True))))),
                envelope(b"{}", flags=2),
            ])
            self.respond(200, data, "application/connect+json")
        elif self.path == "/sandboxes/" + SANDBOX_ID:
            self.respond(204, b"")
        else:
            self.respond(404, b'{"message":"unknown fixture route"}')

    do_POST = handle_request
    do_DELETE = handle_request


class RecipeTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), WireFixture)
        self.server.calls = []
        self.server.failure = None
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()

    def invoke(self, retries="0", check=False):
        endpoint = "http://127.0.0.1:" + str(self.server.server_port)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "E2B_CONNECTION_RETRIES": retries,
               "E2B_API_URL": endpoint, "E2B_SANDBOX_URL": endpoint,
               "E2B_TEMPLATE": "fixture", "E2B_API_KEY": SECRET}
        result = subprocess.run([sys.executable, str(SCRIPT), "--run-id", "fixture-run"] +
                                (["--check-only"] if check else []),
                                env=env, capture_output=True, text=True, timeout=30)
        output = result.stdout + result.stderr
        self.assertNotIn(SECRET, output)
        self.assertNotIn("private.invalid", output)
        self.assertNotIn(endpoint, output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(result.stderr, "")
        return result.returncode, [json.loads(line) for line in result.stdout.splitlines()]

    def test_real_sdk_backend_wire_path_and_receipts(self):
        code, rows = self.invoke()
        self.assertEqual(code, 0, rows)
        self.assertEqual([r[1] for r in self.server.calls],
                         ["/v2/sandboxes", "/process.Process/Start", "/sandboxes/" + SANDBOX_ID])
        self.assertTrue(all(r[2] == "HTTP/1.1" for r in self.server.calls))
        self.assertEqual(json.loads(self.server.calls[0][3])["timeout"], 120)
        request = self.server.command_request
        self.assertEqual(request.process.cwd, "/home/ubuntu")
        self.assertEqual(request.process.cmd, "/bin/bash")
        self.assertEqual(request.process.args, ["-l", "-c", COMMAND])
        self.assertFalse(request.has_field("pty"))
        command = next(r for r in rows if r["event"] == "command_result")
        self.assertEqual(command["status"], "verified")
        self.assertEqual(rows[-1]["sandbox_id"], SANDBOX_ID)
        self.assertEqual(rows[-1]["status"], "accepted")
        self.assertFalse(rows[-1]["native_cleanup_verified"])

    def test_create_503_is_not_retried_and_is_redacted(self):
        self.server.failure = "/v2/sandboxes"
        code, rows = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(len(self.server.calls), 1)
        self.assertEqual(rows[-1]["status"], "unknown")

    def test_command_failure_still_kills_without_exposing_backend_output(self):
        self.server.failure = "/process.Process/Start"
        code, rows = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(rows[-1]["event"], "kill_result")
        self.assertEqual(rows[-1]["status"], "accepted")

    def test_kill_503_is_not_retried_and_is_redacted(self):
        self.server.failure = "/sandboxes/" + SANDBOX_ID
        code, rows = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(len(self.server.calls), 3)
        self.assertEqual(rows[-1]["status"], "unknown")

    def test_retry_guard_and_install_check_make_no_requests(self):
        code, _ = self.invoke(retries="3", check=True)
        self.assertEqual(code, 2)
        code, rows = self.invoke(check=True)
        self.assertEqual(code, 0)
        self.assertEqual(rows[-1]["event"], "installation_checked")
        self.assertEqual(self.server.calls, [])


if __name__ == "__main__":
    unittest.main()
