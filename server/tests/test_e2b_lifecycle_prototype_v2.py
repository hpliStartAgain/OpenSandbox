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

"""Extend the v1 local TLS backend; never use real cluster credentials."""

from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import grpc
import pytest

from tests import test_e2b_lifecycle_prototype as v1
from tests.test_e2b_lifecycle_prototype import fixture  # noqa: F401 -- register shared fixture
from opensandbox_server.api import e2b_lifecycle_prototype_v2 as api
from opensandbox_server.services.fast_sandbox.generated import fastpath_pb2 as pb2


class Backend(v1.CASBackend):
    def __init__(self, store):
        super().__init__(store)
        self.updates, self.resumes = [], []
        self.update_mode = "ok"
        self.before_update = lambda: None
        self.after_update = lambda: None

    def UpdateSandbox(self, request, context):
        assert dict(context.invocation_metadata())["authorization"] == "Bearer local-caller"
        self.updates.append(request)
        self.before_update()
        ref = request.sandbox.namespaced_name
        cr = self.store[(ref.namespace, ref.name)]
        meta = cr["metadata"]
        if (
            self.update_mode == "conflict"
            or request.sandbox.expected_uid != meta["uid"]
            or request.expected_generation != meta["generation"]
        ):
            context.abort(grpc.StatusCode.ABORTED, "secret native conflict")
        assert request.WhichOneof("update") == "expires_at_unix_seconds"
        assert not request.metadata_upsert and not request.metadata_delete_keys
        cr["spec"]["expireTime"] = datetime.fromtimestamp(
            request.expires_at_unix_seconds, timezone.utc
        ).isoformat()
        meta["generation"] += 1
        self.after_update()
        if self.update_mode == "lost":
            context.abort(grpc.StatusCode.UNAVAILABLE, "secret lost response")
        result = pb2.UpdateSandboxResponse(
            sandbox=pb2.SandboxIdentity(namespace=ref.namespace, name=ref.name, uid=meta["uid"]),
            committed_generation=meta["generation"],
        )
        if self.update_mode == "wrong-generation":
            result.committed_generation += 1
        if self.update_mode == "wrong-uid":
            result.sandbox.uid = "replacement"
        return result

    def ResumeSandbox(self, request, context):
        self.resumes.append(request)
        context.abort(grpc.StatusCode.UNIMPLEMENTED, "test must not invoke resume")


@pytest.fixture
def f2(monkeypatch, request):
    monkeypatch.setattr(v1, "CASBackend", Backend)
    f = request.getfixturevalue("fixture")
    f.config.kubernetes.e2b_expiration_prototype_enabled = True
    original = f.client

    def client(*args, **kwargs):
        result = original(*args, **kwargs)
        result.app.include_router(api.router, prefix="/v1")
        return result

    f.client = client
    return f


def future(seconds):
    return (
        (datetime.now(timezone.utc) + timedelta(seconds=seconds))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def body(f, state="Running"):
    result = {
        **v1.EXPECTED,
        "state": state,
        "expectedExpiresAt": f.cr["spec"]["expireTime"],
        "expiresAt": future(1800 if state == "Running" else 120),
    }
    if state == "Paused":
        v1.complete(f.cr)
        result["checkpointIdentity"] = (
            f.client()
            .get(v1.BASE + "/pause-state", headers=v1.HEADERS)
            .json()["checkpointIdentity"]
        )
    return result


def update(f, payload):
    return f.client().post(v1.BASE + "/expiration", json=payload, headers=v1.HEADERS)


def resume_body(f, checkpoint=None):
    if checkpoint is None:
        v1.complete(f.cr)
        checkpoint = (
            f.client()
            .get(v1.BASE + "/pause-state", headers=v1.HEADERS)
            .json()["checkpointIdentity"]
        )
    return {
        "namespace": "ns-one",
        "uid": f.cr["metadata"]["uid"],
        "generation": f.cr["metadata"]["generation"],
        "expiresAt": f.cr["spec"]["expireTime"],
        "checkpointIdentity": checkpoint,
    }


def test_pause_only_deployment_keeps_expiration_disabled(monkeypatch, request):
    monkeypatch.setattr(v1, "CASBackend", Backend)
    f = request.getfixturevalue("fixture")
    client = f.client()
    client.app.include_router(api.router, prefix="/v1")
    for suffix in ("expiration", "resume"):
        response = client.post(v1.BASE + "/" + suffix, json=body(f), headers=v1.HEADERS)
        assert response.status_code == 404
        assert response.headers["cache-control"] == "no-store"
    f.raw.get_namespaced_custom_object.assert_not_called()
    assert not f.backend.calls
    assert client.get(v1.BASE + "/pause-state", headers=v1.HEADERS).status_code == 200


def test_running_extension_actual_readback_and_condition_lag(f2):
    f = f2
    payload = body(f)
    response = update(f, payload)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["protocol"] == "e2b-lifecycle-v2" and result["generation"] == 8
    assert result["preGeneration"] == 7 and result["previousExpiresAt"] == payload[
        "expectedExpiresAt"
    ].replace("+00:00", "Z")
    assert result["expiresAt"] == payload["expiresAt"] and result["checkpointIdentity"] is None
    assert result["state"] == "Pending"  # metadata advanced; native Ready condition is still g7.
    call = f.backend.updates[0]
    assert call.expected_generation == 7 and call.sandbox.expected_uid == "uid-one"
    assert len(f.backend.updates) == 1 and not f.backend.calls and not f.backend.resumes
    f.cr["status"]["observedGeneration"] = 8
    f.cr["status"]["conditions"][0]["observedGeneration"] = 8
    assert f.client().get(v1.BASE + "/pause-state", headers=v1.HEADERS).json()["state"] == "Running"
    assert "s3://" not in response.text and response.headers["cache-control"] == "no-store"


def test_native_checkpoint_digest_matches_existing_opaque_identity(f2):
    f = f2
    payload = body(f, "Paused")
    # This is the original v1 fingerprint for this fixture's prefixed digest.
    assert (
        payload["checkpointIdentity"]
        == "sha256:d1f957b4c3cfa580cbf17a22e2024463a134b40de0f89ad6ed0e67bc2478190a"
    )
    checkpoint = f.cr["status"]["runtime"]["checkpoint"]
    checkpoint["artifactDigest"] = "a" * 64
    observed = f.client().get(v1.BASE + "/pause-state", headers=v1.HEADERS).json()
    assert (
        observed["released"] is True
        and observed["checkpointIdentity"] == payload["checkpointIdentity"]
    )
    result = update(f, payload)
    assert result.status_code == 200
    assert result.json()["checkpointIdentity"] == payload["checkpointIdentity"]
    assert len(f.backend.updates) == 1 and not f.backend.resumes


@pytest.mark.parametrize(
    "digest", ["A" * 64, "0" * 63, "0" * 65, "sha512:" + "a" * 64, "a" * 64 + "\n", None, 123]
)
def test_invalid_native_checkpoint_digest_is_unavailable(f2, digest):
    f = f2
    payload = body(f, "Paused")
    f.cr["status"]["runtime"]["checkpoint"]["artifactDigest"] = digest
    observed = f.client().get(v1.BASE + "/pause-state", headers=v1.HEADERS).json()
    assert observed["released"] is False and observed["checkpointIdentity"] is None
    assert update(f, payload).status_code == 412
    assert not f.backend.updates and not f.backend.resumes


def test_paused_fixed_attempt_deadline_preserves_actual_checkpoint(f2):
    f = f2
    payload = body(f, "Paused")
    response = update(f, payload)
    assert response.status_code == 200, response.text
    result = response.json()
    assert (
        result["state"] == "Paused"
        and result["checkpointIdentity"] == payload["checkpointIdentity"]
    )
    assert result["expiresAt"] == payload["expiresAt"] and result["generation"] == 8
    assert result["expiresAt"] < result["previousExpiresAt"]  # Paused fixed deadline may shorten.
    assert len(f.backend.updates) == 1 and not f.backend.resumes
    # Do not weaken v1 when expiration advances generation past the old release condition.
    observed = f.client().get(v1.BASE + "/pause-state", headers=v1.HEADERS).json()
    assert observed["released"] is False and observed["checkpointIdentity"] is None
    assert update(f, payload).status_code == 412 and len(f.backend.updates) == 1
    # Matching deadline/checkpoint preconditions still cannot prove actual restoration.
    response = f.client().post(
        v1.BASE + "/resume", json=resume_body(f, payload["checkpointIdentity"]), headers=v1.HEADERS
    )
    assert response.status_code == 503 and not f.backend.resumes
    assert "RESUME_LINEAGE_UNAVAILABLE" in response.text


@pytest.mark.parametrize("suffix", ["expiration", "resume"])
def test_disabled_auth_and_tenant_scope_precede_backend(f2, suffix):
    f = f2
    payload = body(f)
    assert f.client().post(v1.BASE + "/" + suffix, json=payload).status_code == 401
    assert (
        f.client()
        .post(v1.BASE + "/" + suffix, json=payload, headers={"OPEN-SANDBOX-API-KEY": "wrong"})
        .status_code
        == 401
    )
    f.config.kubernetes.e2b_lifecycle_prototype_enabled = False
    assert (
        f.client().post(v1.BASE + "/" + suffix, json=payload, headers=v1.HEADERS).status_code == 404
    )
    f.raw.get_namespaced_custom_object.assert_not_called()
    assert not f.backend.updates and not f.backend.resumes


def test_expiration_tenant_positive_and_cross_namespace_denial(f2):
    f = f2
    payload = body(f)
    other = {"OPEN-SANDBOX-API-KEY": "tenant-two-key"}
    own = {"OPEN-SANDBOX-API-KEY": "tenant-one-key"}
    response = f.client(tenants=True).post(v1.BASE + "/expiration", json=payload, headers=other)
    assert response.status_code == 404 and not f.backend.updates
    f.raw.get_namespaced_custom_object.assert_not_called()
    response = f.client(tenants=True).post(v1.BASE + "/expiration", json=payload, headers=own)
    assert (
        response.status_code == 200 and f.store[("ns-two", v1.SID)]["metadata"]["generation"] == 7
    )
    f.provider.list_tenants.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"generation": True},
        {"generation": 0},
        {"generation": 7.0},
        {"state": "Ready"},
        {"expectedExpiresAt": "2026-12-03T08:00:00"},
        {"expiresAt": "2000-01-01T00:00:00Z"},
        {"expiresAt": "2099-01-01T00:00:00.001Z"},
        {"checkpointIdentity": "sha256:" + "a" * 64},
        {"upstream": "https://invalid.example"},
        {"expiresAt": 2000000000},
        {"expectedExpiresAt": None},
    ],
)
def test_invalid_inputs_do_not_read_or_mutate(f2, change):
    f = f2
    payload = body(f)
    payload.update(change)
    response = update(f, payload)
    assert response.status_code == 400, response.text
    f.raw.get_namespaced_custom_object.assert_not_called()
    assert not f.backend.updates and not f.backend.resumes


@pytest.mark.parametrize("kind", ["shorten", "equal", "old-expiry", "old-uid", "old-generation"])
def test_running_preconditions_and_extension_only(f2, kind):
    f = f2
    payload = body(f)
    if kind == "shorten":
        payload["expiresAt"] = future(60)
    if kind == "equal":
        payload["expiresAt"] = (
            datetime.fromisoformat(payload["expectedExpiresAt"]).replace(microsecond=0).isoformat()
        )
    if kind == "old-expiry":
        payload["expectedExpiresAt"] = future(60)
    if kind == "old-uid":
        payload["uid"] = "other"
    if kind == "old-generation":
        payload["generation"] = 6
    assert update(f, payload).status_code == 412 and not f.backend.updates


@pytest.mark.parametrize("mode", ["conflict", "lost", "wrong-generation", "wrong-uid"])
def test_conflict_and_unknown_results_never_retry(f2, mode):
    f = f2
    payload = body(f)
    f.backend.update_mode = mode
    response = update(f, payload)
    assert response.status_code == 503 and response.headers["should-retry"] == "false"
    assert "secret" not in response.text and len(f.backend.updates) == 1
    if mode == "lost":
        assert update(f, payload).status_code == 412 and len(f.backend.updates) == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["metadata"].update(uid="replacement"),
        lambda c: c["metadata"].update(generation=9),
        lambda c: c["metadata"].update(deletionTimestamp="2026-01-01T00:00:00Z"),
        lambda c: c["spec"].update(expireTime="2000-01-01T00:00:00Z"),
        lambda c: c["status"]["runtime"].update(state="Failed"),
    ],
)
def test_readback_changes_do_not_echo_success(f2, change):
    f = f2
    payload = body(f)
    original = f.raw.get_namespaced_custom_object.side_effect

    def read(**kw):
        if f.backend.updates:
            change(f.cr)
        return original(**kw)

    f.raw.get_namespaced_custom_object.side_effect = read
    assert update(f, payload).status_code == 503 and len(f.backend.updates) == 1


def test_paused_checkpoint_changed_in_backend_fails(f2):
    f = f2
    payload = body(f, "Paused")
    f.backend.after_update = lambda: f.cr["status"]["runtime"]["checkpoint"].update(
        artifactDigest="sha256:" + "b" * 64
    )
    assert update(f, payload).status_code == 503 and len(f.backend.updates) == 1


def test_old_deadline_crossed_during_submission_is_unknown(f2, monkeypatch):
    from opensandbox_server.services.fast_sandbox import lifecycle_prototype_v2 as implementation

    f = f2
    payload = body(f)
    offset = [timedelta(0)]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(timezone.utc) + offset[0]

    monkeypatch.setattr(implementation, "datetime", Clock)
    f.backend.after_update = lambda: offset.__setitem__(0, timedelta(minutes=21))
    # New deadline is still future; the original deadline expired in flight.
    assert update(f, payload).status_code == 503 and len(f.backend.updates) == 1


def test_resume_is_explicitly_unavailable_without_actual_source(f2):
    f = f2
    payload = resume_body(f)
    response = f.client().post(v1.BASE + "/resume", json=payload, headers=v1.HEADERS)
    assert response.status_code == 503 and "RESUME_LINEAGE_UNAVAILABLE" in response.text
    assert not f.backend.resumes and not f.backend.updates and f.cr["spec"]["state"] == "Paused"
    payload["checkpointIdentity"] = "sha256:" + "0" * 64
    assert f.client().post(v1.BASE + "/resume", json=payload, headers=v1.HEADERS).status_code == 412
    assert not f.backend.resumes and not f.backend.updates


def test_duplicate_json_and_noop_do_not_mutate(f2):
    f = f2
    payload = body(f)
    raw = json.dumps(payload)[:-1] + ',"generation":8}'
    response = f.client().post(
        v1.BASE + "/expiration",
        content=raw,
        headers={**v1.HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 400 and not f.backend.updates
    f.raw.get_namespaced_custom_object.assert_not_called()


def test_production_asgi_registration(f2, monkeypatch):
    from opensandbox_server.main import app, app_config

    f = f2
    monkeypatch.setattr(app_config.server, "api_key", "native-test-key")
    monkeypatch.setattr(app.state, "config", f.config)
    monkeypatch.setattr(app, "middleware_stack", None)
    response = TestClient(app).post(v1.BASE + "/expiration", json=body(f), headers=v1.HEADERS)
    assert response.status_code == 200 and response.json()["generation"] == 8
