# Copyright 2025 The OpenSandbox Authors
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

from datetime import datetime, timedelta, timezone

from fastapi.exceptions import HTTPException
from fastapi.testclient import TestClient

from unittest.mock import AsyncMock

from opensandbox_server.api import lifecycle
from opensandbox_server.api.schema import AllocationSummary, CredentialProxyStatus, ImageSpec, Sandbox, SandboxStatus
from opensandbox_server.services.interception_mode import ModeReadbackTarget


def test_get_sandbox_returns_service_payload(
    client: TestClient,
    auth_headers: dict,
    monkeypatch,
) -> None:
    now = datetime.now(timezone.utc)

    target = ModeReadbackTarget("127.0.0.1:18080", "00" * 32)
    probe = AsyncMock(return_value=CredentialProxyStatus(interception_mode="credential-bound"))
    monkeypatch.setattr(lifecycle, "read_interception_mode", probe)

    class StubService:
        @staticmethod
        def get_sandbox_detail(sandbox_id: str):
            assert sandbox_id == "sbx-001"
            return Sandbox(
                id=sandbox_id,
                image=ImageSpec(uri="python:3.11"),
                status=SandboxStatus(state="Running"),
                metadata={"team": "infra"},
                allocation=AllocationSummary(poolRef="pool-runc"),
                entrypoint=["python", "-V"],
                expiresAt=now + timedelta(hours=1),
                createdAt=now,
            ), target

    monkeypatch.setattr(lifecycle, "sandbox_service", StubService())

    response = client.get("/v1/sandboxes/sbx-001", headers=auth_headers)

    assert response.status_code == 200
    payload = response.json()
    assert response.headers["cache-control"] == "no-store"
    probe.assert_awaited_once_with(target)
    assert payload["credentialProxy"] == {"interceptionMode": "credential-bound"}
    assert payload["id"] == "sbx-001"
    assert payload["status"]["state"] == "Running"
    assert payload["image"]["uri"] == "python:3.11"
    assert payload["allocation"] == {
        "mode": "pool",
        "poolRef": "pool-runc",
        "state": "allocated",
    }


def test_get_sandbox_propagates_not_found(
    client: TestClient,
    auth_headers: dict,
    monkeypatch,
) -> None:
    class StubService:
        @staticmethod
        def get_sandbox_detail(sandbox_id: str):
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "SANDBOX_NOT_FOUND",
                    "message": f"Sandbox {sandbox_id} not found",
                },
            )

    monkeypatch.setattr(lifecycle, "sandbox_service", StubService())

    response = client.get("/v1/sandboxes/missing", headers=auth_headers)

    assert response.status_code == 404
    assert response.json() == {
        "code": "SANDBOX_NOT_FOUND",
        "message": "Sandbox missing not found",
    }


def test_get_sandbox_omits_none_fields(
    client: TestClient,
    auth_headers: dict,
    monkeypatch,
) -> None:
    now = datetime.now(timezone.utc)

    class StubService:
        @staticmethod
        def get_sandbox_detail(sandbox_id: str):
            return Sandbox(
                id=sandbox_id,
                image=ImageSpec(uri="python:3.11"),
                status=SandboxStatus(state="Running"),
                metadata=None,
                entrypoint=["python", "-V"],
                expiresAt=None,
                createdAt=now,
            ), None

    monkeypatch.setattr(lifecycle, "sandbox_service", StubService())

    response = client.get("/v1/sandboxes/sbx-manual", headers=auth_headers)

    assert response.status_code == 200
    payload = response.json()
    assert "expiresAt" not in payload
    assert "metadata" not in payload
    assert "credentialProxy" not in payload
    assert "allocation" not in payload
    assert "reason" not in payload["status"]
    assert "message" not in payload["status"]
    assert "lastTransitionAt" not in payload["status"]
