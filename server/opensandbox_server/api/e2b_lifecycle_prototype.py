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

"""Private fork routes; existing lifecycle endpoints and OpenAPI stay unchanged."""

import hmac
import json

from fastapi import APIRouter, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from opensandbox_server.api import lifecycle
from opensandbox_server.middleware.auth import SANDBOX_API_KEY_HEADER
from opensandbox_server.services.composite_service import CompositeSandboxService
from opensandbox_server.services.fast_sandbox.service import FastSandboxService
from opensandbox_server.services.fast_sandbox.lifecycle_prototype import (
    LifecyclePrototype,
    PausePrecondition,
    failure,
)
from opensandbox_server.tenants.context import get_current_tenant

PREFIX = "/v1/internal/e2b/"
router = APIRouter(prefix="/internal/e2b", include_in_schema=False)


class PrototypeNoStoreMiddleware:
    """Also covers authentication errors before private route dispatch."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def no_store(message):
            if message["type"] == "http.response.start":
                message["headers"] = [
                    (k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"
                ]
                message["headers"].append((b"cache-control", b"no-store"))
            await send(message)

        await self.app(
            scope, receive, no_store if scope.get("path", "").startswith(PREFIX) else send
        )


def _helper(request: Request) -> LifecyclePrototype:
    config = request.app.state.config
    if not config.kubernetes or not config.kubernetes.e2b_lifecycle_prototype_enabled:
        raise failure(404, "E2B_PROTOTYPE_DISABLED")
    provider = request.app.state.tenant_provider
    if config.tenants is not None or provider is not None:
        # Only AuthMiddleware creates this state from a verified management key.
        tenant = getattr(request.state, "tenant", None)
        if provider is None or tenant is None or tenant != get_current_tenant():
            raise failure(403, "E2B_PROTOTYPE_AUTH_REQUIRED")
        namespace = tenant.namespace
    else:
        # Existing anonymous server mode must never open this helper. Recheck
        # the same key, so a missing/misordered middleware cannot grant access.
        key = config.server.api_key or ""
        supplied = request.headers.get(SANDBOX_API_KEY_HEADER, "")
        if not key.strip() or not hmac.compare_digest(supplied.encode(), key.encode()):
            raise failure(401, "E2B_PROTOTYPE_AUTH_REQUIRED")
        namespace = config.kubernetes.namespace or "default"
    if not namespace:
        raise failure(403, "E2B_PROTOTYPE_AUTH_REQUIRED")
    service = lifecycle.sandbox_service
    if isinstance(service, CompositeSandboxService):
        service = service.fsb_service
    if not isinstance(service, FastSandboxService):
        raise failure(404, "E2B_PROTOTYPE_UNSUPPORTED")
    return LifecyclePrototype(service, namespace)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


@router.get("/sandboxes/{sandbox_id}/pause-state")
async def observe_pause(sandbox_id: str, request: Request):
    helper = _helper(request)
    return await run_in_threadpool(helper.observe, sandbox_id)


@router.post("/sandboxes/{sandbox_id}/pause")
async def conditional_pause(sandbox_id: str, request: Request):
    helper = _helper(request)
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise failure(400, "E2B_PROTOTYPE_INVALID_REQUEST")
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 4096:
            raise failure(400, "E2B_PROTOTYPE_INVALID_REQUEST")
    try:
        body = json.loads(raw, object_pairs_hook=_unique_pairs)
        expected = PausePrecondition.model_validate(body)
    except (ValueError, TypeError, ValidationError):
        raise failure(400, "E2B_PROTOTYPE_INVALID_REQUEST") from None
    return await run_in_threadpool(helper.pause, sandbox_id, expected)
