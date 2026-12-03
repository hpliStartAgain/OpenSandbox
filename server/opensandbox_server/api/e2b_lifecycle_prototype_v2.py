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

"""Second fork increment, reusing v1's authentication and fixed namespace."""

import json

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from opensandbox_server.api.e2b_lifecycle_prototype import _helper, _unique_pairs
from opensandbox_server.services.fast_sandbox.lifecycle_prototype import failure
from opensandbox_server.services.fast_sandbox.lifecycle_prototype_v2 import (
    ExpirationPrecondition,
    ResumePrecondition,
    LifecyclePrototypeV2,
)

router = APIRouter(prefix="/internal/e2b", include_in_schema=False)


async def _execute(sandbox_id: str, request: Request, model, method: str):
    base = _helper(request)
    if not request.app.state.config.kubernetes.e2b_expiration_prototype_enabled:
        raise failure(404, "E2B_PROTOTYPE_DISABLED")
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
        expected = model.model_validate(json.loads(raw, object_pairs_hook=_unique_pairs))
    except (ValueError, TypeError):
        raise failure(400, "E2B_PROTOTYPE_INVALID_REQUEST") from None
    helper = LifecyclePrototypeV2(base.service, base.namespace)
    return await run_in_threadpool(getattr(helper, method), sandbox_id, expected)


@router.post("/sandboxes/{sandbox_id}/expiration")
async def conditional_expiration(sandbox_id: str, request: Request):
    return await _execute(sandbox_id, request, ExpirationPrecondition, "expiration")


@router.post("/sandboxes/{sandbox_id}/resume")
async def conditional_resume(sandbox_id: str, request: Request):
    return await _execute(sandbox_id, request, ResumePrecondition, "resume")
