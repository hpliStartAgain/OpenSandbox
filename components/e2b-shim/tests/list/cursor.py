"""Normal pinned SDK on loopback shim/native fixtures; no SDK modifications."""
import importlib.metadata
import sys
from e2b import Sandbox
from e2b.sandbox.sandbox_api import SandboxQuery
assert importlib.metadata.version('e2b') == '2.62.1'
url, key = sys.argv[1:]
opts = dict(api_url=url, api_key=key, retries=0)
sandboxes = []
try:
    for name in ['one', 'two']:
        sb = Sandbox.create(template='base', timeout=300, metadata={'kind':'cursor', 'team':name}, **opts)
        sandboxes.append(sb)
        info = sb.get_info()
        assert info.sandbox_id == sb.sandbox_id and info.cpu_count == 2 and info.memory_mb == 768
    p = Sandbox.list(query=SandboxQuery(metadata={'kind':'cursor'}), limit=1, **opts)
    first = p.next_items()
    assert len(first) == 1 and p.has_next
    second = p.next_items()
    assert len(second) == 1 and not p.has_next
    assert {first[0].sandbox_id, second[0].sandbox_id} == {s.sandbox_id for s in sandboxes}
    filtered = Sandbox.list(query=SandboxQuery(metadata={'team':'one'}), limit=1, **opts)
    assert [s.sandbox_id for s in filtered.next_items()] == [sandboxes[0].sandbox_id] and not filtered.has_next
    print('PASS normal e2b==2.62.1: two automatic creates/info; limit=1 -> two distinct pages; metadata filter; no manual signer/PATCH')
finally:
    for sb in sandboxes:
        assert sb.kill() is True
