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

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from opensandbox_server.services.docker.docker_service import DockerSandboxService
from opensandbox_server.services.docker.networking import EGRESS_SIDECAR_LABEL
from opensandbox_server.config import EgressConfig
from opensandbox_server.services.helpers import credential_proxy_mode_env, split_egress_env
from opensandbox_server.services.interception_mode import (
    MODE_KEY_ENV,
    ModeReadbackTarget,
    read_interception_mode,
)
from opensandbox_server.services.k8s.agent_sandbox_provider import AgentSandboxProvider
from opensandbox_server.services.k8s.batchsandbox_provider import BatchSandboxProvider
from opensandbox_server.services.k8s.egress_helper import provision_mode_readback
from opensandbox_server.services.k8s.kubernetes_service import KubernetesSandboxService

# The Go management endpoint tests the same cross-language vector.
KEY = bytes(range(32)).hex()
NONCE = bytes(range(32, 64)).hex()
AUTH = "627c6c25f55003d2b602d31b77ec473f7aeb0ee2185880168a69abc6cd62e6a1"
PROOF = "c4204d184aa3c23beb325ad4a987e8a140225021bc773f296cda2d4f0f4698c0"


@pytest.mark.asyncio
async def test_live_mode_readback_uses_a_fresh_authenticated_response(monkeypatch):
    seen = []
    response_status = 200
    proof = PROOF
    mode = "credential-bound"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, dict(self.headers)))
            self.send_response(response_status)
            self.send_header("OpenSandbox-Mode-Proof", proof)
            self.end_headers()
            self.wfile.write(json.dumps({"interceptionMode": mode}).encode())

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(
            "opensandbox_server.services.interception_mode.secrets.token_hex", lambda _: NONCE
        )
        target = ModeReadbackTarget(f"127.0.0.1:{server.server_port}", KEY)
        confirmed = await read_interception_mode(target)
        assert confirmed is not None and confirmed.interception_mode == "credential-bound"
        path, headers = seen[0]
        assert path == "/credential-proxy/interception-mode"
        assert headers["OpenSandbox-Mode-Authorization"] == AUTH
        assert headers["OpenSandbox-Mode-Challenge"] == NONCE
        assert KEY not in headers.values()
        assert KEY not in repr(target)
        mode = "all"
        assert await read_interception_mode(target) is None
        mode = "credential-bound"
        proof = AUTH
        assert await read_interception_mode(target) is None
        proof = PROOF
        response_status = 404
        assert await read_interception_mode(target) is None
        monkeypatch.setattr(
            "opensandbox_server.services.interception_mode.secrets.token_hex", lambda _: "77" * 32
        )
        response_status = 200
        assert await read_interception_mode(target) is None
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


@pytest.mark.parametrize("template", ["template", "podTemplate"])
def test_owned_k8s_credential_sidecar_uses_internal_target(monkeypatch, template):
    namespace, sandbox_id = "tenant", "sandbox"
    app = {"name": "sandbox", "env": []}
    sidecar = {"name": "egress", "env": []}
    pod = {"containers": [app, sidecar], "automountServiceAccountToken": False}
    provision_mode_readback(
        pod, SimpleNamespace(credential_proxy_enabled=True, require_credential_bound=False)
    )
    assert not app["env"]
    assert sidecar["env"][0]["name"] == MODE_KEY_ENV
    workload = {"spec": {template: {"spec": pod}}}
    service = object.__new__(KubernetesSandboxService)
    if template == "template":
        workload["metadata"] = {"annotations": {"sandbox.opensandbox.io/endpoints": '["::1"]'}}
        provider = object.__new__(BatchSandboxProvider)
    else:
        workload["status"] = {"podIPs": ["::1"]}
        provider = object.__new__(AgentSandboxProvider)
    service.workload_provider = MagicMock(wraps=provider)
    service._resolve_namespace_for_lookup = MagicMock(return_value=namespace)
    mod = "opensandbox_server.services.k8s.kubernetes_service"
    owned = MagicMock(return_value=workload)
    monkeypatch.setattr(mod + "._get_owned_workload_or_404", owned)
    sandbox = SimpleNamespace(status=SimpleNamespace(state="Running"))
    monkeypatch.setattr(mod + "._build_sandbox_from_workload", lambda *args: sandbox)
    detail, target = service.get_sandbox_detail(sandbox_id)
    assert detail is sandbox
    assert target == ModeReadbackTarget("[::1]:18080", sidecar["env"][0]["value"])
    owned.assert_called_once_with(service.workload_provider, namespace, sandbox_id)
    service.workload_provider.get_internal_endpoint.assert_called_once_with(
        workload, 18080, sandbox_id
    )
    pod["shareProcessNamespace"] = True
    assert service.get_sandbox_detail(sandbox_id) == (sandbox, None)
    del sidecar["env"][:]
    provision_mode_readback(
        pod, SimpleNamespace(credential_proxy_enabled=True, require_credential_bound=False)
    )
    assert sidecar["env"] == []


def test_docker_reads_sidecar_identity_and_published_management_port():
    service = object.__new__(DockerSandboxService)
    sandbox = SimpleNamespace(status=SimpleNamespace(state="Running"))
    container = SimpleNamespace(attrs={"HostConfig": {"NetworkMode": "container:egress-id"}})
    service._get_container_by_sandbox_id = MagicMock(return_value=container)
    service._container_to_sandbox = MagicMock(return_value=sandbox)
    service._resolve_proxy_host = MagicMock(return_value="127.0.0.1")
    service.docker_client = MagicMock()
    config = {"Labels": {EGRESS_SIDECAR_LABEL: "sbx"}, "Env": [f"{MODE_KEY_ENV}={KEY}"]}
    service.docker_client.containers.get.return_value.attrs = {
        "Config": config,
        "State": {"Running": True},
        "NetworkSettings": {"Ports": {"18080/tcp": [{"HostPort": "48123"}]}},
    }
    assert service.get_sandbox_detail("sbx") == (
        sandbox,
        ModeReadbackTarget("127.0.0.1:48123", KEY),
    )
    service.docker_client.containers.get.assert_called_once_with("egress-id")
    config["Labels"][EGRESS_SIDECAR_LABEL] = "other"
    assert service.get_sandbox_detail("sbx") == (sandbox, None)
    config["Labels"][EGRESS_SIDECAR_LABEL] = "sbx"
    config["Env"] = []
    assert service.get_sandbox_detail("sbx") == (sandbox, None)
    with pytest.raises(ValueError):
        split_egress_env({MODE_KEY_ENV: KEY})


def test_operator_mode_is_applied_only_to_credential_enabled_sidecars():
    base = {"image": "egress:test", "mode": "dns+nft"}
    assert credential_proxy_mode_env(EgressConfig(**base), True, {}) == {}
    legacy = EgressConfig(**base, credential_proxy_interception_mode="all")
    assert credential_proxy_mode_env(legacy, True, {}) == {
        "OPENSANDBOX_EGRESS_EXPERIMENTAL_REVISION_RUNTIME": "false"
    }
    selected = EgressConfig(
        **base,
        credential_proxy_interception_mode="credential-bound",
        credential_proxy_passthrough_hosts=["*.logs.example"],
    )
    assert credential_proxy_mode_env(selected, False, {}) == {}
    env = credential_proxy_mode_env(selected, True, {})
    assert env["OPENSANDBOX_EGRESS_EXPERIMENTAL_REVISION_RUNTIME"] == "true"
    assert json.loads(env["OPENSANDBOX_EGRESS_MITMPROXY_PASSTHROUGH_HOSTS"]) == ["*.logs.example"]
    for name in env:
        with pytest.raises(ValueError, match="not allowed"):
            split_egress_env({name: "override"})
    with pytest.raises(ValueError, match="credentialProxy.enabled"):
        credential_proxy_mode_env(
            selected, False, {"OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT": "true"}
        )
    with pytest.raises(ValueError, match="extra interception ports"):
        credential_proxy_mode_env(
            selected, True, {"OPENSANDBOX_EGRESS_MITMPROXY_EXTRA_PORTS": "8443"}
        )
    with pytest.raises(ValueError, match="dns.nft"):
        EgressConfig(
            image="egress:test", mode="dns", credential_proxy_interception_mode="credential-bound"
        )
    with pytest.raises(ValueError, match="requires credential-bound"):
        EgressConfig(
            **base, credential_proxy_interception_mode="all", credential_proxy_passthrough_hosts=[]
        )


def test_credential_bound_native_sidecar_starts_before_workload_and_keeps_private_state():
    settings = SimpleNamespace(credential_proxy_enabled=True, require_credential_bound=True)
    main = {"name": "sandbox"}
    egress = {"name": "egress", "env": []}
    init = {"name": "execd-init"}
    spec = {
        "automountServiceAccountToken": False,
        "containers": [main, egress],
        "initContainers": [init],
    }
    provision_mode_readback(spec, settings)
    assert spec["containers"] == [main]
    assert spec["initContainers"] == [egress, init]
    assert egress["restartPolicy"] == "Always"
    assert spec["schedulingGates"] == [{"name": "sandbox.opensandbox.io/credential-bound-startup"}]
    assert egress["command"][:2] == ["/bin/sh", "-ec"]
    assert 'test "$OPENSANDBOX_POD_UID" = "$OPENSANDBOX_AUTHORIZED_POD_UID"' in egress["command"][2]
    assert egress["command"][2].endswith("exec /opt/opensandbox-egress/start-credential-bound.sh")
    assert egress["startupProbe"]["exec"]["command"] == [
        "python3",
        "/opt/opensandbox-egress/confirm-credential-bound.py",
    ]
    assert egress["volumeMounts"] == [
        {"name": "egress-credential-startup", "mountPath": "/var/lib/opensandbox-egress-startup"}
    ]
    assert "volumeMounts" not in main and "env" not in main
    assert egress["env"][0]["name"] == MODE_KEY_ENV
    with pytest.raises(ValueError, match="dedicated Pod network"):
        provision_mode_readback({**spec, "hostNetwork": True}, settings)
    spec["shareProcessNamespace"] = True
    with pytest.raises(ValueError, match="private PID"):
        provision_mode_readback(spec, settings)


@pytest.mark.parametrize("mode", [None, "all", "credential-bound"])
@pytest.mark.parametrize("provider_class", [BatchSandboxProvider, AgentSandboxProvider])
def test_pod_owner_grant_is_opt_in_and_backend_specific(mode, provider_class):
    from opensandbox_server.api.schema import ImageSpec, NetworkPolicy
    from opensandbox_server.services.k8s.egress_helper import CREDENTIAL_BOUND_GATE, CREDENTIAL_BOUND_OWNER
    from opensandbox_server.services.k8s.workload_provider import EgressWorkloadSettings

    client = MagicMock()
    client.create_custom_object.return_value = {"metadata": {"name": "sandbox", "uid": "original", "resourceVersion": "7"}}
    provider = provider_class(client)
    settings = EgressWorkloadSettings(
        network_policy=NetworkPolicy(default_action="deny"), image="egress:test", mode="dns+nft",
        auth_token=None, credential_proxy_enabled=True, require_credential_bound=mode == "credential-bound",
        env={}, disable_ipv6=False, resource_requests=None, resource_limits=None,
    )
    args = dict(sandbox_id="sandbox", namespace="default", image_spec=ImageSpec(uri="alpine"),
                entrypoint=["sleep", "60"], env={}, resource_limits={}, labels={}, expires_at=None,
                execd_image="execd:test", egress_settings=settings)
    if mode == "credential-bound" and provider_class is AgentSandboxProvider:
        with pytest.raises(ValueError, match="dedicated BatchSandbox"):
            provider.create_workload(**args)
        client.create_custom_object.assert_not_called()
        return
    provider.create_workload(**args)
    body = client.create_custom_object.call_args.kwargs["body"]
    pod = body["spec"]["template" if provider_class is BatchSandboxProvider else "podTemplate"]
    if mode == "credential-bound":
        assert body["metadata"]["annotations"][CREDENTIAL_BOUND_OWNER] == "pending"
        assert CREDENTIAL_BOUND_OWNER not in pod["metadata"].get("annotations", {})
        assert pod["spec"]["schedulingGates"] == [{"name": CREDENTIAL_BOUND_GATE}]
        assert client.patch_custom_object.call_args.kwargs["body"] == {"metadata": {
            "uid": "original", "resourceVersion": "7", "annotations": {CREDENTIAL_BOUND_OWNER: "original"},
        }}
        provider.get_workload = MagicMock(return_value=body)
        client.reset_mock()
        for action in (provider.pause_sandbox, provider.resume_sandbox):
            with pytest.raises(ValueError, match="unsupported"):
                action("sandbox", "default")
        assert not client.mock_calls
    else:
        assert "schedulingGates" not in pod["spec"]
        assert CREDENTIAL_BOUND_OWNER not in body["metadata"].get("annotations", {})
        client.patch_custom_object.assert_not_called()
