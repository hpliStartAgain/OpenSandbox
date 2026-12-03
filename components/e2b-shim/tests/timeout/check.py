# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
"""Official SDK -> unchanged production CLI -> disposable loopback HTTP fixtures."""
import argparse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.metadata
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time
import urllib.request

os.environ['E2B_CONNECTION_RETRIES'] = '0'
from e2b import Sandbox, SandboxException, ServiceBusyException

parser = argparse.ArgumentParser()
parser.add_argument('--shim', type=Path, required=True)
args = parser.parse_args()
assert importlib.metadata.version('e2b') == '2.62.1'
signal.alarm(60)
lock = threading.Lock()
state = {'sandbox': None, 'token': '', 'renews': 0, 'inits': 0, 'mode': '', 'sent': None, 'post_reads': 0}

def stamp(value):
    return value.isoformat().replace('+00:00', 'Z')

def now():
    return datetime.now(timezone.utc)

class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def response(self, code, body=None, headers=None):
        data = b'' if body is None else json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        with lock:
            if self.path == '/envd/metrics':
                valid = state['token'] and self.headers.get('X-Access-Token') == state['token']
                return self.response(200 if valid else 401, {} if valid else None)
            if self.headers.get('OPEN-SANDBOX-API-KEY') != 'fixture-native':
                return self.response(401)
            if self.path == '/v1/sandboxes/sdk-timeout':
                if state['sandbox'] and state['mode'].startswith('pending-'):
                    state['post_reads'] += 1
                    if state['mode'] == 'pending-converges':
                        state['sandbox']['status']['state'] = 'Pending' if state['post_reads'] <= 2 else 'Running'
                    elif state['mode'] == 'pending-fails':
                        state['sandbox']['status']['state'] = 'Pending' if state['post_reads'] == 1 else 'Failed'
                return self.response(200, state['sandbox']) if state['sandbox'] else self.response(404)
            if self.path == '/v1/sandboxes/sdk-timeout/endpoints/49983':
                return self.response(200, {'endpoint': fixture_url + '/envd', 'headers': {}})
            return self.response(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length', '0'))))
        with lock:
            if self.path == '/envd/init':
                state['inits'] += 1
                state['token'] = body['accessToken']
                return self.response(204, headers={'X-Envd-Version': '0.8.0', 'X-Envd-Defaults': '{"user":"user","fallback":false}'})
            if self.headers.get('OPEN-SANDBOX-API-KEY') != 'fixture-native':
                return self.response(401)
            if self.path == '/v1/sandboxes':
                state['sandbox'] = {'id': 'sdk-timeout', 'createdAt': stamp(now()), 'expiresAt': stamp(now() + timedelta(seconds=body['timeout'])), 'status': {'state': 'Running', 'lastTransitionAt': stamp(now())}, 'metadata': body['metadata']}
                return self.response(202, state['sandbox'])
            if self.path == '/v1/sandboxes/sdk-timeout/renew-expiration':
                state['renews'] += 1
                if state['mode'].startswith('next-pending-'):
                    state['mode'] = state['mode'].replace('next-', '', 1)
                    state['post_reads'] = 0
                deadline = datetime.fromisoformat(body['expiresAt'].replace('Z', '+00:00'))
                state['sent'] = deadline
                if state['mode'] == 'conflict':
                    return self.response(409, {'code': 'CONFLICT', 'message': 'fixture conflict'})
                state['sandbox']['expiresAt'] = stamp(deadline.replace(microsecond=0))
                if state['mode'] == 'drop':
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                return self.response(200, body)
            return self.response(404)

    def do_DELETE(self):
        with lock:
            state['sandbox'] = None
        self.response(204)

server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
fixture_url = 'http://127.0.0.1:' + str(server.server_port)
threading.Thread(target=server.serve_forever, daemon=True).start()
# Reserve a loopback endpoint only; no external backend/config/credentials.
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
base = 'http://127.0.0.1:' + str(port)
env = {k: v for k, v in os.environ.items() if not k.startswith('E2B_SHIM_')}
env.update({
    'E2B_SHIM_NATIVE_API_URL': fixture_url + '/v1', 'E2B_SHIM_LISTEN': '127.0.0.1:' + str(port),
    'E2B_SHIM_ADAPTER_ID': 'sdk-fixture', 'E2B_SHIM_HMAC_KEY_VERSION': 'v1',
    'E2B_SHIM_ADAPTER_API_KEY': 'fixture-adapter', 'E2B_SHIM_NATIVE_API_KEY': 'fixture-native', 'E2B_SHIM_HMAC_KEY': 'fixture-hmac',
    'E2B_SHIM_TIMEOUT_MAX_SECONDS': '3600',
    'E2B_SHIM_TEMPLATES': json.dumps([{'template_id':'base', 'native_template_id':'native', 'revision':'rev-1', 'default_user':'user', 'expected_envd_version':'0.8.0', 'timeout_max_seconds':600}]),
})
options = dict(template='base', api_url=base + '/compat/e2b', api_key='fixture-adapter', sandbox_url=fixture_url + '/envd', http_version='1.1', retries=0, timeout=300)

def start(enabled):
    command = [str(args.shim.resolve()), 'adapter']
    if enabled:
        command.append('--experimental-positive-timeout')
    process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            with urllib.request.urlopen(base + '/healthz', timeout=.2):
                return process
        except OSError:
            if process.poll() is not None:
                raise RuntimeError('adapter failed to start')
            time.sleep(.02)
    process.terminate()
    process.wait(timeout=5)
    raise RuntimeError('adapter startup timed out')

def stop(process):
    process.terminate()
    process.wait(timeout=5)

def expect_error(sandbox, value, marker=None):
    try:
        sandbox.set_timeout(value)
    except (SandboxException, ServiceBusyException) as exc:
        if marker is not None:
            assert f"[{marker}]" in str(exc)
        return type(exc).__name__
    raise AssertionError('SDK call unexpectedly succeeded')

process = None
try:
    process = start(False)
    sandbox = Sandbox.create(**options)
    assert expect_error(sandbox, 60)
    assert state['renews'] == 0
    print('PASS production adapter default-off', flush=True)
    sandbox.kill()
    stop(process)
    process = start(True)
    sandbox = Sandbox.create(**options)
    initial_inits = state['inits']
    old = datetime.fromisoformat(state['sandbox']['expiresAt'].replace('Z', '+00:00'))
    for seconds in (1, 59, 600):
        begin = now()
        assert sandbox.set_timeout(seconds) is None
        end = now()
        with lock:
            sent = state['sent']
            persisted = datetime.fromisoformat(state['sandbox']['expiresAt'].replace('Z', '+00:00'))
        assert begin + timedelta(seconds=seconds) <= sent <= end + timedelta(seconds=seconds)
        assert persisted == sent.replace(microsecond=0)
        assert persisted < old if seconds == 1 else persisted > old
        old = persisted
        print('PASS official SDK set_timeout(' + str(seconds) + ') persisted whole seconds', flush=True)
    with lock:
        state['mode'] = 'next-pending-converges'
        before = state['renews']
    assert sandbox.set_timeout(59) is None
    assert state['renews'] == before + 1 and state['post_reads'] >= 4
    print('PASS official SDK successful receipt Pending converges with one renewal', flush=True)
    with lock:
        state['mode'] = ''
    for value in (0, -1, 601):
        before = state['renews']
        name = expect_error(sandbox, value)
        assert state['renews'] == before
        print('PASS official SDK rejection ' + str(value) + ': ' + name, flush=True)
    for mode in ('conflict', 'drop'):
        with lock:
            state['mode'] = mode
            before = state['renews']
        name = expect_error(sandbox, 60, "timeout_outcome_ambiguous" if mode == "drop" else None)
        assert state['renews'] == before + 1
        print('PASS official SDK ' + mode + ' surfaced once: ' + name, flush=True)
    with lock:
        state['mode'] = 'next-pending-fails'
        state['sandbox']['status']['state'] = 'Running'
        before = state['renews']
    assert expect_error(sandbox, 59, 'timeout_applied_state_unconfirmed') == 'ServiceBusyException'
    assert state['renews'] == before + 1 and state['post_reads'] == 2
    print('PASS official SDK Pending-to-Failed 503 surfaced without replay', flush=True)
    assert state['inits'] == initial_inits
    sandbox.kill()
    print('PASS no re-init, delete through same adapter; fake backend only', flush=True)
finally:
    if process is not None and process.poll() is None:
        stop(process)
    server.shutdown()
    server.server_close()
