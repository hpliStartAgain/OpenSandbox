# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
"""Pinned unmodified SDK -> ordinary serve CLI -> disposable loopback fixtures."""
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
import urllib.parse
import urllib.request

os.environ['E2B_CONNECTION_RETRIES'] = '0'
from e2b import Sandbox, SandboxException, ServiceBusyException

parser = argparse.ArgumentParser()
parser.add_argument('--shim', type=Path, required=True)
parser.add_argument('--expiration-v2', action='store_true')
args = parser.parse_args()
assert importlib.metadata.version('e2b') == '2.62.1'
signal.alarm(60)
lock = threading.Lock()
state = {'sandbox': None, 'token': '', 'mutations': 0, 'inits': 0, 'proofs': 0, 'mode': '', 'generation': 1, 'expirations': 0, 'proof_pending': 0}

def stamp(value):
    return value.isoformat().replace('+00:00', 'Z')

def now():
    return datetime.now(timezone.utc)

class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def response(self, code, body=None, headers=None):
        data = body.encode() if isinstance(body, str) else b'' if body is None else json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain' if isinstance(body, str) else 'application/json')
        self.send_header('Content-Length', str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        with lock:
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith('/envd/'):
                valid = state['token'] and self.headers.get('X-Access-Token') == state['token']
                valid = valid and self.headers.get('X-Native-Route') == 'fixture-route'
                if path == '/envd/metrics':
                    return self.response(200 if valid else 401)
                if path == '/envd/files':
                    return self.response(200 if valid else 401, 'original-instance-marker' if valid else None)
                return self.response(404)
            if self.headers.get('OPEN-SANDBOX-API-KEY') != 'fixture-native':
                return self.response(401)
            if path == '/v1/sandboxes/sdk-connect':
                return self.response(200, state['sandbox']) if state['sandbox'] else self.response(404)
            if path == '/v1/sandboxes/sdk-connect/endpoints/49983':
                return self.response(200, {'endpoint': fixture_url + '/envd', 'headers': {'X-Native-Route': 'fixture-route'}})
            if path == '/v1/internal/e2b/sandboxes/sdk-connect/pause-state':
                state['proofs'] += 1
                if state['mode'] == 'old-server':
                    return self.response(404)
                s = state['sandbox']
                observed_state = s['status']['state']
                if state['proof_pending'] > 0:
                    observed_state = 'Pending'
                    state['proof_pending'] -= 1
                return self.response(200, {'protocol': 'e2b-lifecycle-v1', 'sandboxId': s['id'], 'namespace': 'fixture-ns', 'uid': 'fixture-uid',
                    'generation': state['generation'], 'expiresAt': s['expiresAt'], 'state': observed_state, 'desiredState': 'Running', 'deleting': False,
                    'released': False, 'checkpointIdentity': None, 'ownership': s['metadata']})
            return self.response(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length', '0'))))
        with lock:
            if self.path == '/envd/init':
                state['inits'] += 1
                if state['mode'] == 'generation-during-init':
                    state['generation'] += 1
                state['token'] = body['accessToken']
                return self.response(204, headers={'X-Envd-Version': '0.8.0', 'X-Envd-Defaults': '{"user":"user","fallback":false}'})
            if self.path == '/v1/internal/e2b/sandboxes/sdk-connect/expiration' and args.expiration_v2:
                assert self.headers.get('OPEN-SANDBOX-API-KEY') == 'fixture-native'
                assert set(body) == {'namespace', 'uid', 'generation', 'state', 'expectedExpiresAt', 'expiresAt'}
                old = state['sandbox']['expiresAt']
                generation = state['generation']
                if state['mode'] == 'admin-longer':
                    state['sandbox']['expiresAt'] = stamp(now() + timedelta(hours=1))
                    state['generation'] += 1
                    return self.response(412)
                assert body['namespace'] == 'fixture-ns' and body['uid'] == 'fixture-uid' and body['state'] == 'Running'
                assert body['generation'] == generation
                expected = datetime.fromisoformat(body['expectedExpiresAt'].replace('Z', '+00:00'))
                current = datetime.fromisoformat(old.replace('Z', '+00:00'))
                target = datetime.fromisoformat(body['expiresAt'].replace('Z', '+00:00'))
                assert expected == current and target.microsecond == 0 and target > current and target > now()
                state['mutations'] += 1
                state['expirations'] += 1
                state['sandbox']['expiresAt'] = body['expiresAt']
                state['generation'] += 1
                if state['mode'] == 'pending-receipt':
                    state['proof_pending'] = 1
                if state['mode'] == 'drop-expiration':
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                return self.response(200, {'protocol': 'e2b-lifecycle-v2', 'sandboxId': 'sdk-connect', 'namespace': 'fixture-ns', 'uid': 'fixture-uid',
                    'preGeneration': generation, 'generation': generation + 1, 'state': 'Pending' if state['mode'] == 'pending-receipt' else 'Running', 'previousExpiresAt': old,
                    'expiresAt': body['expiresAt'], 'checkpointIdentity': None})
            if self.path.startswith('/v1/internal/e2b/'):
                return self.response(404)
            state['mutations'] += 1
            if self.path == '/v1/sandboxes' and self.headers.get('OPEN-SANDBOX-API-KEY') == 'fixture-native':
                state['generation'] = 1
                request_clock = now().replace(microsecond=700001)
                state['sandbox'] = {'id': 'sdk-connect', 'createdAt': stamp(request_clock.replace(microsecond=0)), 'expiresAt': stamp(now() + timedelta(seconds=body['timeout'])),
                    'status': {'state': 'Running'}, 'metadata': body['metadata']}
                return self.response(202, {**state['sandbox'], 'createdAt': stamp(request_clock)})
            return self.response(500)

    def do_DELETE(self):
        with lock:
            state['mutations'] += 1
            state['sandbox'] = None
        self.response(204)

server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
fixture_url = 'http://127.0.0.1:' + str(server.server_port)
threading.Thread(target=server.serve_forever, daemon=True).start()

def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

api_port, data_port = free_port(), free_port()
api, data = 'http://127.0.0.1:' + str(api_port), 'http://127.0.0.1:' + str(data_port)
env = {k: v for k, v in os.environ.items() if not k.startswith('E2B_SHIM_')}
env.update({'E2B_SHIM_NATIVE_API_URL': fixture_url + '/v1', 'E2B_SHIM_LISTEN': '127.0.0.1:' + str(api_port),
    'E2B_SHIM_ADAPTER_ID': 'sdk-fixture', 'E2B_SHIM_HMAC_KEY_VERSION': 'v1', 'E2B_SHIM_ADAPTER_API_KEY': 'fixture-adapter',
    'E2B_SHIM_NATIVE_API_KEY': 'fixture-native', 'E2B_SHIM_HMAC_KEY': 'fixture-hmac', 'E2B_SHIM_TIMEOUT_MAX_SECONDS': '3600',
    'E2B_SHIM_TEMPLATES': json.dumps([{'template_id': 'base', 'native_template_id': 'native', 'revision': 'rev-1',
        'default_user': 'user', 'expected_envd_version': '0.8.0'}])})
options = dict(api_url=api + '/compat/e2b', api_key='fixture-adapter', sandbox_url=data, http_version='1.1', retries=0)

def start(enabled):
    command = [str(args.shim.resolve()), 'serve', '--router-listen', '127.0.0.1:' + str(data_port)]
    if enabled:
        command.append('--native-prototype')
    process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            with urllib.request.urlopen(api + '/healthz', timeout=.2):
                return process
        except OSError:
            if process.poll() is not None:
                raise RuntimeError('serve failed to start')
            time.sleep(.02)
    process.terminate()
    process.wait(timeout=5)
    raise RuntimeError('serve startup timeout')

def stop(process):
    process.terminate()
    process.wait(timeout=5)

def rejected(**kw):
    try:
        Sandbox.connect('sdk-connect', **options, **kw)
    except (SandboxException, ServiceBusyException) as exc:
        return type(exc).__name__
    raise AssertionError('connect unexpectedly succeeded')

process = None
try:
    process = start(False)
    sandbox = Sandbox.create(template='base', timeout=1200, **options)
    assert rejected()
    assert state['proofs'] == 0
    stop(process)
    process = start(True)
    assert rejected() == 'ServiceBusyException'
    assert state['mutations'] == 1 and state['inits'] == 1
    print('PASS restarted managed router admission is unknown and connect stays closed', flush=True)
    # A separate explicit create establishes trusted in-process admission. The
    # rejected connect never allocates or initializes a replacement.
    sandbox.kill()
    sandbox = Sandbox.create(template='base', timeout=1200, **options)
    mutations, inits = state['mutations'], state['inits']
    original_token = state['token']
    expiry = state['sandbox']['expiresAt']
    # Only the existing trusted Open from this explicit create may be confirmed.
    session = Sandbox.connect('sdk-connect', **options)
    assert session.sandbox_id == sandbox.sandbox_id
    assert session.files.read('/marker') == 'original-instance-marker'
    session.connect(timeout=59)
    assert state['token'] == original_token and state['inits'] == inits
    assert state['mutations'] == mutations and state['sandbox']['expiresAt'] == expiry
    print('PASS SDK class/instance connect 200, existing trusted router admission, original token and read; zero connect mutation', flush=True)
    for invalid in (0, -1, 3601):
        assert rejected(timeout=invalid)
    assert rejected(on_resume='reboot')
    state['mode'] = 'old-server'
    assert rejected() == 'ServiceBusyException'
    state['mode'] = ''
    state['sandbox']['status']['state'] = 'Paused'
    assert rejected() == 'ServiceBusyException'
    state['sandbox']['status']['state'] = 'Running'
    state['sandbox']['expiresAt'] = stamp(now() + timedelta(seconds=30))
    if not args.expiration_v2:
        assert rejected() == 'ServiceBusyException'
        assert state['mutations'] == mutations and state['inits'] == inits and state['token'] == original_token
        print('PASS default-off, invalid timeout/memory, proof capability gap, Paused and missing conditional-renew rejection; no replay/init', flush=True)
    else:
        # Fresh explicit create supplies the real init measurement and original
        # short native lifetime; connect must not adopt an unexplained rewrite.
        session.kill()
        session = Sandbox.create(template='base', timeout=60, **options)
        mutations, inits = state['mutations'], state['inits']
        original_token = state['token']
        state['mode'] = 'pending-receipt'
        begin = now()
        session = Sandbox.connect('sdk-connect', timeout=180, **options)
        state['mode'] = ''
        fixed = datetime.fromisoformat(state['sandbox']['expiresAt'].replace('Z', '+00:00'))
        assert 179 <= (fixed - begin).total_seconds() <= 181
        assert state['expirations'] == 1 and state['mutations'] == mutations + 1
        assert state['inits'] == inits and state['token'] == original_token
        assert session.files.read('/marker') == 'original-instance-marker'
        session.connect(timeout=59)
        assert state['expirations'] == 1  # existing longer TTL: read-only
        print('PASS SDK Pending receipt converges by exact read-only v1 observations; original/init-measured version and token/router retained, longer TTL read-only', flush=True)
        # A lost response after actual extension must remain an error, even when
        # reconciliation sees the new deadline; a later request cannot reopen.
        session.kill()
        session = Sandbox.create(template='base', timeout=60, **options)
        inits = state['inits']
        state['mode'] = 'drop-expiration'
        assert rejected(timeout=180) == 'ServiceBusyException'
        assert state['expirations'] == 2
        assert rejected(timeout=59) == 'ServiceBusyException'
        assert state['expirations'] == 2 and state['inits'] == inits
        print('PASS SDK lost-after-execution receipt: 503, one mutation, read-only reconciliation, no reopen/replay', flush=True)
        state['mode'] = ''
        session.kill()
        session = Sandbox.create(template='base', timeout=60, **options)
        before = state['expirations']
        state['mode'] = 'admin-longer'
        assert rejected(timeout=180) == 'ServiceBusyException'
        assert state['expirations'] == before
        assert datetime.fromisoformat(state['sandbox']['expiresAt'].replace('Z', '+00:00')) > now() + timedelta(minutes=50)
        print('PASS SDK conditional conflict preserves administrator longer deadline; no unconditional fallback', flush=True)
    state['mode'] = ''
    session.kill()
    state['mode'] = 'generation-during-init'
    mutations = state['mutations']
    try:
        Sandbox.create(template='base', timeout=60, **options)
    except ServiceBusyException:
        pass
    else:
        raise AssertionError('create returned admission after generation changed during init')
    assert state['mutations'] == mutations + 1 and state['sandbox'] is not None
    assert rejected(timeout=10) == 'ServiceBusyException'
    print('PASS init identity drift denies create and connect; no unconditional delete or second allocation', flush=True)
finally:
    if process is not None and process.poll() is None:
        stop(process)
    server.shutdown()
    server.server_close()
