"""Unmodified pinned SDK -> real shim HTTP -> local native/envd fixtures only."""
import importlib.metadata
import os
import sys
from datetime import datetime, timezone
import httpx
from e2b import Sandbox
from e2b.sandbox.sandbox_api import SandboxQuery
from e2b.api.client.api.sandboxes import get_v2_sandboxes
from e2b.api.client import AuthenticatedClient

assert importlib.metadata.version('e2b') == '2.62.1'
url, key, sandbox_id = sys.argv[1:4]
mode = sys.argv[4] if len(sys.argv)>4 else "ok"
os.environ['E2B_API_URL'] = url
os.environ['E2B_API_KEY'] = key
os.environ['NO_PROXY'] = '127.0.0.1,localhost'
if mode != 'ok':
    from e2b.exceptions import ServiceBusyException, SandboxException
    p = Sandbox.list(query=SandboxQuery(metadata={'team': 'hidden'}) if mode.startswith('instance_') else None, limit=1 if mode.startswith('list_limit_') else 200)
    if mode == 'empty':
        assert p.next_items() == [] and not p.has_next
    else:
        try:
            p.next_items()
            raise AssertionError('false success')
        except (ServiceBusyException, SandboxException) as exc:
            assert mode in str(exc), str(exc)
            assert p.has_next  # failed request did not advance pagination
            if mode.startswith(('instance_', 'backend_', 'list_collection_')):
                assert isinstance(exc, ServiceBusyException)
    print('PASS normal pinned SDK mode:', mode)
    raise SystemExit(0)
p = Sandbox.list(limit=200)
rows = p.next_items()
assert len(rows) == 1 and rows[0].sandbox_id == sandbox_id
assert rows[0].metadata == {'team': 'user'}
assert not p.has_next
for query in [SandboxQuery(metadata={'team': 'missing'}), SandboxQuery(template='missing'), SandboxQuery(started_after=datetime(2099, 1, 1, tzinfo=timezone.utc))]:
    p = Sandbox.list(query=query, limit=1)
    assert p.next_items() == [] and not p.has_next
p = Sandbox.list(query=SandboxQuery(metadata={'team': 'user'}), order='asc', limit=1)
assert len(p.next_items()) == 1 and not p.has_next
# Original generated parser, not a hand-written response decoder.
client = AuthenticatedClient(base_url=url, token=key, prefix='')
client.set_httpx_client(httpx.Client(base_url=url, headers={'X-API-Key':key}, trust_env=False))
response = get_v2_sandboxes.sync_detailed(client=client, limit=200)
assert response.status_code == 200 and len(response.parsed) == 1
row = response.parsed[0]
assert row.disk_size_mb == 9216 and row.cpu_count == 2 and row.memory_mb == 768
assert row.envd_version == '0.1.4'
print('PASS e2b==2.62.1 high-level paginator and original generated ListedSandbox parser over local HTTP')
