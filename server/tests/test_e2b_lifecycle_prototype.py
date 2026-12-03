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

"""Local HTTP -> native service -> TLS gRPC CAS, with inert Kubernetes API fixtures."""

from concurrent import futures
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
import grpc
from kubernetes.client import CustomObjectsApi, ApiException
import pytest

from opensandbox_server.api import lifecycle, e2b_lifecycle_prototype as api
from opensandbox_server.config import (
    AppConfig,
    KubernetesRuntimeConfig,
    RuntimeConfig,
    ServerConfig,
)
from opensandbox_server.middleware.auth import AuthMiddleware
from opensandbox_server.services.fast_sandbox.cr_mapping import METADATA_PREFIX
from opensandbox_server.services.fast_sandbox.fastpath_client import FastPathClient
from opensandbox_server.services.fast_sandbox.generated import fastpath_pb2 as pb2
from opensandbox_server.services.fast_sandbox.generated import fastpath_pb2_grpc as rpc
from opensandbox_server.services.fast_sandbox.service import FastSandboxService
from opensandbox_server.services.k8s.client import K8sClient
from opensandbox_server.tenants.models import TenantEntry

SID = "fsb-test"
BASE = f"/v1/internal/e2b/sandboxes/{SID}"
HEADERS = {"OPEN-SANDBOX-API-KEY": "native-test-key"}
EXPECTED = {"namespace": "ns-one", "uid": "uid-one", "generation": 7}


def sandbox(namespace="ns-one", uid="uid-one"):
    return {
        "metadata": {
            "name": SID,
            "namespace": namespace,
            "uid": uid,
            "generation": 7,
            "resourceVersion": "10",
            "creationTimestamp": "2026-01-01T00:00:00Z",
            "labels": {
                METADATA_PREFIX + key: value
                for key, value in {
                    "e2b-shim-managed": "true",
                    "e2b-shim-schema": "v1",
                    "e2b-shim-adapter": "adapter-1",
                    "e2b-shim-revision": "rev-1",
                    "e2b-shim-key-ver": "v1",
                    "private-secret": "not-for-response",
                }.items()
            },
        },
        "spec": {
            "state": "Running",
            "image": "test-image",
            "poolRef": "test-pool",
            "expireTime": (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat(),
        },
        "status": {
            "observedGeneration": 7,
            "runtime": {"state": "Ready"},
            "dataPlane": {"state": "Ready"},
            "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 7}],
        },
    }


def complete(cr):
    generation = cr["metadata"]["generation"]
    cr["spec"]["state"] = "Paused"
    cr["status"] = {
        "observedGeneration": generation,
        "placement": {"attempt": 4},  # 96e41031 ClearAssignment retains this fence.
        "runtime": {
            "state": "Paused",
            "checkpoint": {
                "checkpointID": "opaque-task-not-a-hash",
                "manifestRef": "s3://private/checkpoint/manifest.json",
                "artifactDigest": "sha256:" + "a" * 64,
            },
        },
        "dataPlane": {"state": "Unavailable"},
        "conditions": [{"type": "Suspended", "status": "True", "observedGeneration": generation}],
    }


class CASBackend(rpc.FastPathServiceServicer):
    def __init__(self, store):
        self.store, self.calls = store, []
        self.mode = "ok"
        self.before = lambda: None

    def PauseSandbox(self, request, context):
        assert dict(context.invocation_metadata())["authorization"] == "Bearer local-caller"
        self.calls.append(request)
        self.before()
        ref = request.sandbox.namespaced_name
        cr = self.store[(ref.namespace, ref.name)]
        meta = cr["metadata"]
        if (
            self.mode == "conflict"
            or request.sandbox.expected_uid != meta["uid"]
            or (request.expected_generation and request.expected_generation != meta["generation"])
        ):
            context.abort(grpc.StatusCode.ABORTED, "private native conflict route-token-secret")
        if cr["spec"]["state"] != "Paused":
            cr["spec"]["state"] = "Paused"
            meta["generation"] += 1
            cr["status"]["runtime"]["state"] = "Pausing"
        if self.mode == "lost":
            context.abort(grpc.StatusCode.UNAVAILABLE, "private lost response s3://private")
        if self.mode == "empty":
            return pb2.PauseSandboxResponse()
        info = pb2.SandboxInfo(
            identity=pb2.SandboxIdentity(namespace=ref.namespace, name=ref.name, uid=meta["uid"]),
            state=pb2.SANDBOX_STATE_PAUSED,
        )
        generation = meta["generation"]
        if self.mode == "wrong-generation":
            generation += 1
        if self.mode == "wrong-uid":
            info.identity.uid = "replacement"
        if self.mode == "wrong-state":
            info.state = pb2.SANDBOX_STATE_RUNNING
        return pb2.PauseSandboxResponse(sandbox=info, generation=generation)


@pytest.fixture
def fixture(monkeypatch, fastpath_tls):
    config = AppConfig(
        server=ServerConfig(api_key="native-test-key"),
        runtime=RuntimeConfig(type="kubernetes", execd_image="test-image"),
        kubernetes=KubernetesRuntimeConfig(
            namespace="ns-one", e2b_lifecycle_prototype_enabled=True
        ),
    )
    store = {("ns-one", SID): sandbox(), ("ns-two", SID): sandbox("ns-two", "uid-two")}
    backend = CASBackend(store)
    ca, key = fastpath_tls
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    rpc.add_FastPathServiceServicer_to_server(backend, server)
    port = server.add_secure_port(
        "127.0.0.1:0", grpc.ssl_server_credentials([(key.read_bytes(), ca.read_bytes())])
    )
    server.start()
    fastpath = FastPathClient(
        f"127.0.0.1:{port}", token_source=Mock(token=lambda: "local-caller"), tls_ca_file=str(ca)
    )
    with patch.object(K8sClient, "_load_config"):
        k8s = K8sClient(config.kubernetes)
    # Any accidental informer/background fallback makes this test fail.
    k8s._get_informer = Mock(side_effect=AssertionError("cached reads forbidden"))
    raw = Mock(spec=CustomObjectsApi)

    def read(**kw):
        cr = store.get((kw["namespace"], kw["name"]))
        if cr is None:
            raise ApiException(status=404)
        return deepcopy(cr)

    raw.get_namespaced_custom_object.side_effect = read
    k8s._custom_objects_api = raw
    service = FastSandboxService(config, fastpath_client=fastpath, k8s_client=k8s)
    monkeypatch.setattr(lifecycle, "sandbox_service", service)
    provider = Mock()
    provider.lookup.side_effect = lambda key: {
        "tenant-one-key": TenantEntry("one", "ns-one"),
        "tenant-two-key": TenantEntry("two", "ns-two"),
    }.get(key)
    provider.list_tenants.side_effect = AssertionError("namespace enumeration forbidden")
    service.set_tenant_provider(provider)

    def client(tenants=False, middleware=True):
        app = FastAPI()
        app.state.config = config
        app.state.tenant_provider = provider if tenants else None
        if middleware:
            app.add_middleware(
                AuthMiddleware, config=config, tenant_provider=app.state.tenant_provider
            )
        app.add_middleware(api.PrototypeNoStoreMiddleware)
        app.include_router(api.router, prefix="/v1")
        app.include_router(lifecycle.router, prefix="/v1")
        return TestClient(app)

    f = SimpleNamespace(
        config=config,
        store=store,
        backend=backend,
        client=client,
        raw=raw,
        service=service,
        provider=provider,
        cr=store[("ns-one", SID)],
    )
    yield f
    service.close()
    server.stop(None).wait()


def post(f, body=EXPECTED, **kwargs):
    return f.client().post(BASE + "/pause", json=body, headers=HEADERS, **kwargs)


def test_default_disabled_and_original_endpoint_unchanged(fixture):
    f = fixture
    assert KubernetesRuntimeConfig().e2b_lifecycle_prototype_enabled is False
    f.config.kubernetes.e2b_lifecycle_prototype_enabled = False
    assert f.client().get(BASE + "/pause-state", headers=HEADERS).status_code == 404
    assert post(f).status_code == 404
    assert f.raw.get_namespaced_custom_object.call_count == 0 and not f.backend.calls
    f.service.set_tenant_provider(None)
    f.service._cr_reader.get = lambda ns, sid: deepcopy(f.store[(ns, sid)])
    response = f.client().post(f"/v1/sandboxes/{SID}/pause", headers=HEADERS)
    assert response.status_code == 202 and response.content == b""
    assert f.backend.calls[-1].expected_generation == 0  # legacy behavior retained
    assert "/v1/internal/e2b" not in json.dumps(f.client().get("/openapi.json").json())


@pytest.mark.parametrize(
    "headers",
    [{}, {"OPEN-SANDBOX-API-KEY": "wrong"}, {"X-Fast-Sandbox-Route-Credential": "native-test-key"}],
)
def test_auth_before_reads(fixture, headers):
    f = fixture
    for suffix, method in [("/pause-state", "get"), ("/pause", "post")]:
        response = getattr(f.client(), method)(BASE + suffix, headers=headers)
        assert response.status_code == 401
        assert response.headers["cache-control"] == "no-store"
    f.raw.get_namespaced_custom_object.assert_not_called()
    assert not f.backend.calls


def test_anonymous_and_missing_middleware_fail_closed(fixture):
    f = fixture
    f.config.server.api_key = None
    assert f.client().get(BASE + "/pause-state").status_code == 401
    f.config.server.api_key = "native-test-key"
    assert f.client(middleware=False).get(BASE + "/pause-state").status_code == 401
    assert (
        f.client(tenants=True, middleware=False)
        .get(BASE + "/pause-state", headers=HEADERS)
        .status_code
        == 403
    )
    f.raw.get_namespaced_custom_object.assert_not_called()


def test_tenant_namespace_bound_no_enumeration(fixture):
    f = fixture
    one, two = (
        {"OPEN-SANDBOX-API-KEY": "tenant-one-key"},
        {"OPEN-SANDBOX-API-KEY": "tenant-two-key"},
    )
    a = f.client(tenants=True).get(BASE + "/pause-state", headers=one)
    b = f.client(tenants=True).get(BASE + "/pause-state", headers=two)
    assert a.json()["uid"] == "uid-one" and b.json()["uid"] == "uid-two"
    denied = f.client(tenants=True).post(BASE + "/pause", json=EXPECTED, headers=two)
    assert denied.status_code == 404 and not f.backend.calls
    del f.store[("ns-one", SID)]
    assert f.client(tenants=True).get(BASE + "/pause-state", headers=one).status_code == 404
    assert f.raw.get_namespaced_custom_object.call_args.kwargs["namespace"] == "ns-one"
    f.provider.list_tenants.assert_not_called()


def test_authenticated_tenant_can_pause_own_namespace(fixture):
    f = fixture
    response = f.client(tenants=True).post(
        BASE + "/pause", json=EXPECTED, headers={"OPEN-SANDBOX-API-KEY": "tenant-one-key"}
    )
    assert response.status_code == 200 and response.json()["generation"] == 8
    assert f.store[("ns-two", SID)]["metadata"]["generation"] == 7
    assert f.raw.get_namespaced_custom_object.call_args.kwargs["_request_timeout"] == (3.0, 5.0)
    f.provider.list_tenants.assert_not_called()


def test_cas_receipt_then_authoritative_release(fixture):
    f = fixture
    response = post(f)
    assert response.status_code == 200, response.text
    assert response.json() == {
        "protocol": "e2b-lifecycle-v1",
        "sandboxId": SID,
        "namespace": "ns-one",
        "uid": "uid-one",
        "preGeneration": 7,
        "generation": 8,
    }
    request = f.backend.calls[0]
    assert request.expected_generation == 7 and request.sandbox.expected_uid == "uid-one"
    pending = f.client().get(BASE + "/pause-state", headers=HEADERS).json()
    assert (
        pending["state"] == "Pausing"
        and not pending["released"]
        and pending["checkpointIdentity"] is None
    )
    complete(f.cr)
    done = f.client().get(BASE + "/pause-state", headers=HEADERS)
    body = done.json()
    assert body["released"] and body["generation"] == 8 and body["state"] == "Paused"
    assert (
        body["checkpointIdentity"].startswith("sha256:") and len(body["checkpointIdentity"]) == 71
    )
    assert len(body["ownership"]) == 5 and done.headers["cache-control"] == "no-store"
    for private in [
        "s3://",
        "manifestRef",
        "artifactDigest",
        "not-for-response",
        "route-token",
        "opaque-task",
    ]:
        assert private not in done.text
    identity = body["checkpointIdentity"]
    f.cr["status"]["runtime"]["checkpoint"]["manifestRef"] += "-changed"
    assert (
        f.client().get(BASE + "/pause-state", headers=HEADERS).json()["checkpointIdentity"]
        != identity
    )
    assert len(f.backend.calls) == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["metadata"].update(
            annotations={"sandbox.fast.io/assignment": "still-assigned"}
        ),
        lambda c: c["status"].update(placement={"fastletName": "still-assigned"}),
        lambda c: c["status"].update(placement={"fastletPodUID": "still-assigned"}),
        lambda c: c["status"].update(placement={"recovery": {"deadline": "2026-12-03T08:00:00Z"}}),
        lambda c: c["status"].update(observedGeneration=6),
        lambda c: c["status"]["conditions"][0].update(observedGeneration=6),
        lambda c: c["status"]["runtime"]["checkpoint"].pop("manifestRef"),
        lambda c: c["status"]["runtime"]["checkpoint"].update(
            artifactDigest="not-a-manifest-digest"
        ),
        lambda c: c["status"]["runtime"].update(state="Pausing"),
        lambda c: c["spec"].update(state="Running"),
        lambda c: c["metadata"].update(deletionTimestamp="2026-01-01T00:00:00Z"),
    ],
)
def test_release_requires_entire_barrier(fixture, change):
    f = fixture
    complete(f.cr)
    change(f.cr)
    body = f.client().get(BASE + "/pause-state", headers=HEADERS).json()
    assert body["released"] is False and body["checkpointIdentity"] is None
    assert not f.backend.calls


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        {},
        {**EXPECTED, "generation": True},
        {**EXPECTED, "generation": 7.0},
        {**EXPECTED, "generation": 0},
        {**EXPECTED, "uid": ""},
        {**EXPECTED, "url": "https://invalid.example"},
    ],
)
def test_invalid_request_no_reads_or_mutation(fixture, body):
    assert post(fixture, body).status_code == 400
    fixture.raw.get_namespaced_custom_object.assert_not_called()
    assert not fixture.backend.calls


@pytest.mark.parametrize(
    "raw",
    [
        '{"namespace":"ns-one","uid":"uid-one","generation":7,"generation":8}',
        "{} {}",
        "null",
        "x" * 4097,
    ],
)
def test_strict_raw_request(fixture, raw):
    response = fixture.client().post(
        BASE + "/pause", content=raw, headers={**HEADERS, "Content-Type": "application/json"}
    )
    assert response.status_code == 400 and not fixture.backend.calls
    fixture.raw.get_namespaced_custom_object.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["metadata"].update(uid="recreated"),
        lambda c: c["metadata"].update(generation=8),
        lambda c: c["spec"].update(state="Paused"),
        lambda c: c["status"]["runtime"].update(state="Failed"),
        lambda c: c["spec"].update(expireTime="2000-01-01T00:00:00Z"),
        lambda c: c["spec"].pop("expireTime"),
        lambda c: c["metadata"].update(deletionTimestamp="2026-01-01T00:00:00Z"),
    ],
)
def test_preconditions_no_mutation(fixture, change):
    change(fixture.cr)
    response = post(fixture)
    assert response.status_code == 412 and not fixture.backend.calls


@pytest.mark.parametrize(
    "mode", ["conflict", "lost", "empty", "wrong-generation", "wrong-uid", "wrong-state"]
)
def test_generic_conflict_bad_and_lost_receipts_never_409_or_replay(fixture, mode):
    f = fixture
    f.backend.mode = mode
    response = post(f)
    assert response.status_code == 503 and response.headers["should-retry"] == "false"
    assert (
        "private" not in response.text
        and "s3://" not in response.text
        and len(f.backend.calls) == 1
    )
    if mode == "lost":
        assert post(f).status_code == 412 and len(f.backend.calls) == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["metadata"].update(uid="recreated"),
        lambda c: c["metadata"].update(generation=9),
        lambda c: c["spec"].update(expireTime="2000-01-01T00:00:00Z"),
        lambda c: c["metadata"].update(deletionTimestamp="2026-01-01T00:00:00Z"),
    ],
)
def test_post_submission_changes_fail_closed(fixture, change):
    f = fixture
    # Direct API read #2 happens after the native mutation and receipt.
    original = f.raw.get_namespaced_custom_object.side_effect

    def read(**kw):
        if f.backend.calls:
            change(f.cr)
        return original(**kw)

    f.raw.get_namespaced_custom_object.side_effect = read
    assert post(f).status_code == 503 and len(f.backend.calls) == 1


def test_native_generation_race_rejects_single_cas(fixture):
    f = fixture
    f.backend.before = lambda: f.cr["metadata"].update(generation=8)
    response = post(f)
    assert response.status_code == 503 and len(f.backend.calls) == 1
    assert f.cr["spec"]["state"] == "Running"


def test_post_commit_disappearance_is_unknown_not_absent(fixture):
    f = fixture
    original = f.raw.get_namespaced_custom_object.side_effect

    def read(**kw):
        if f.backend.calls:
            raise ApiException(status=404)
        return original(**kw)

    f.raw.get_namespaced_custom_object.side_effect = read
    assert post(f).status_code == 503 and len(f.backend.calls) == 1


def test_invalid_id_content_type_and_ownership_are_not_authority(fixture):
    f = fixture
    assert (
        f.client()
        .get(BASE.replace(SID, "native-container") + "/pause-state", headers=HEADERS)
        .status_code
        == 404
    )
    assert (
        f.client()
        .get(BASE.replace(SID, "fsb-bad_id") + "/pause-state", headers=HEADERS)
        .status_code
        == 400
    )
    assert f.client().post(BASE + "/pause", content="{}", headers=HEADERS).status_code == 400
    f.raw.get_namespaced_custom_object.assert_not_called()
    # These protected labels are exposed as facts, never accepted as credentials.
    f.cr["metadata"]["labels"][METADATA_PREFIX + "e2b-shim-adapter"] = "not/a/label"
    body = f.client().get(BASE + "/pause-state", headers=HEADERS).json()
    assert "e2b-shim-adapter" not in body["ownership"]
    assert not f.backend.calls


def test_read_error_and_wrong_identity_are_value_free(fixture):
    f = fixture
    f.raw.get_namespaced_custom_object.side_effect = RuntimeError("storage-secret s3://private")
    response = f.client().get(BASE + "/pause-state", headers=HEADERS)
    assert response.status_code == 503 and "storage-secret" not in response.text
    f.raw.get_namespaced_custom_object.side_effect = None
    f.raw.get_namespaced_custom_object.return_value = sandbox("ns-two", "uid-two")
    assert f.client().get(BASE + "/pause-state", headers=HEADERS).status_code == 503
    assert not f.backend.calls


def test_production_asgi_registration(fixture, monkeypatch):
    from opensandbox_server.main import app, app_config

    # Exercise the shipped ASGI entrypoint; do not run lifespan or a cluster.
    monkeypatch.setattr(app_config.server, "api_key", "native-test-key")
    monkeypatch.setattr(app.state, "config", fixture.config)
    monkeypatch.setattr(app, "middleware_stack", None)
    response = TestClient(app).get(BASE + "/pause-state", headers=HEADERS)
    assert response.status_code == 200 and response.json()["uid"] == "uid-one"
    assert response.headers["cache-control"] == "no-store"
