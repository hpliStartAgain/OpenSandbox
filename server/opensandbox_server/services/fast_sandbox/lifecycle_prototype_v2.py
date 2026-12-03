# pyright: reportAttributeAccessIssue=false
# Protobuf bindings expose dynamic attributes.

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

"""Conditional expiration; no claimed restoration without native source evidence."""

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Literal, Optional

from pydantic import Field, model_validator

from opensandbox_server.services.fast_sandbox.lifecycle_prototype import (
    LifecyclePrototype,
    PausePrecondition,
    PROTOCOL,
    failure,
)

PROTOCOL_V2 = "e2b-lifecycle-v2"
RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z")
CHECKPOINT = r"sha256:[0-9a-f]{64}"


def timestamp(value: str) -> datetime:
    if not RFC3339.fullmatch(value):
        raise ValueError("timezone-aware RFC3339 required")
    result = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    return result


class ExpirationPrecondition(PausePrecondition):
    state: Literal["Running", "Paused"]
    expectedExpiresAt: str = Field(max_length=64)
    expiresAt: str = Field(max_length=64)
    checkpointIdentity: Optional[str] = Field(default=None, pattern="^" + CHECKPOINT + "$")

    @model_validator(mode="after")
    def validate_fields(self):
        timestamp(self.expectedExpiresAt)
        target = timestamp(self.expiresAt)
        if target.microsecond or target <= datetime.now(timezone.utc):
            raise ValueError("future whole-second deadline required")
        if (self.state == "Paused") != (self.checkpointIdentity is not None):
            raise ValueError("checkpoint required only for Paused")
        return self


class ResumePrecondition(PausePrecondition):
    expiresAt: str = Field(max_length=64)
    checkpointIdentity: str = Field(pattern="^" + CHECKPOINT + "$")

    @model_validator(mode="after")
    def validate_fields(self):
        timestamp(self.expiresAt)
        return self


def checkpoint_identity(cr: dict) -> Optional[str]:
    """Fingerprint actual native tuple; never derive a native task ID or echo input."""
    meta = cr["metadata"]
    checkpoint = (cr.get("status") or {}).get("runtime", {}).get("checkpoint") or {}
    fields = [checkpoint.get(k) for k in ("checkpointID", "manifestRef", "artifactDigest")]
    if not all(isinstance(v, str) and v for v in fields):
        return None
    digest = checkpoint.get("artifactDigest")
    if not isinstance(digest, str) or re.fullmatch(CHECKPOINT, digest) is None:
        return None
    raw = json.dumps(
        [PROTOCOL, meta["namespace"], meta["uid"], *fields],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def release_fence(cr: dict, generations: tuple[int, ...]) -> bool:
    """Read native bindings and the retained release condition without rewriting CR facts."""
    status = cr.get("status") or {}
    placement = status.get("placement") or {}
    meta = cr["metadata"]
    return (
        not meta.get("deletionTimestamp")
        and cr["spec"].get("state") == "Paused"
        and status.get("runtime", {}).get("state") == "Paused"
        and status.get("observedGeneration") in generations
        and not (meta.get("annotations") or {}).get("sandbox.fast.io/assignment")
        and not any(placement.get(k) for k in ("fastletName", "fastletPodUID", "recovery"))
        and any(
            c.get("type") == "Suspended"
            and c.get("status") == "True"
            and c.get("observedGeneration") in generations
            for c in status.get("conditions") or []
        )
    )


class LifecyclePrototypeV2(LifecyclePrototype):
    def _preimage(self, sandbox_id: str, expected: PausePrecondition, expires_at: str):
        if expected.namespace != self.namespace:
            raise failure(404, "E2B_PROTOTYPE_NOT_FOUND")
        cr = self._read(sandbox_id)
        observed = self._project(cr)
        if (
            observed["uid"] != expected.uid
            or observed["generation"] != expected.generation
            or observed["deleting"]
            or not self._valid_deadline(observed)
            or timestamp(observed["expiresAt"]) != timestamp(expires_at)
        ):
            raise failure(412, "E2B_PROTOTYPE_PRECONDITION_FAILED")
        return cr, observed

    def expiration(self, sandbox_id: str, expected: ExpirationPrecondition) -> dict:
        before_cr, before = self._preimage(sandbox_id, expected, expected.expectedExpiresAt)
        target = timestamp(expected.expiresAt)
        previous = timestamp(before["expiresAt"])
        if before["state"] != expected.state or before["desiredState"] != expected.state:
            raise failure(412, "E2B_PROTOTYPE_PRECONDITION_FAILED")
        if expected.state == "Running":
            if target <= previous:
                raise failure(412, "E2B_PROTOTYPE_EXTENSION_REQUIRED")
        elif (
            not before["released"]
            or before["checkpointIdentity"] != expected.checkpointIdentity
            or target == previous
        ):
            raise failure(412, "E2B_PROTOTYPE_PRECONDITION_FAILED")
        try:
            result = self.service.fastpath_client.update_expiration(
                self.namespace,
                sandbox_id,
                int(target.timestamp()),
                expected_uid=expected.uid,
                expected_generation=expected.generation,
            )
        except Exception:
            raise failure(503, "E2B_PROTOTYPE_SUBMISSION_UNKNOWN") from None
        try:
            identity = result.sandbox
            if (
                identity.namespace != self.namespace
                or identity.name != sandbox_id
                or identity.uid != expected.uid
                or result.committed_generation != expected.generation + 1
            ):
                raise ValueError("invalid native receipt")
            after_cr = self._read(sandbox_id)
            after = self._project(after_cr)
            if (
                after["uid"] != expected.uid
                or after["generation"] != result.committed_generation
                or after["desiredState"] != expected.state
                or after["deleting"]
                or not self._valid_deadline(after)
                or datetime.now(timezone.utc) >= previous
                or timestamp(after["expiresAt"]) != target
            ):
                raise ValueError("changed after submission")
            actual_checkpoint = None
            if expected.state == "Running":
                status = after_cr.get("status") or {}
                if (
                    after["state"] not in ("Running", "Pending")
                    or status.get("runtime", {}).get("state") != "Ready"
                    or status.get("dataPlane", {}).get("state") != "Ready"
                ):
                    raise ValueError("runtime no longer ready")
            else:
                actual_checkpoint = checkpoint_identity(after_cr)
                if actual_checkpoint != checkpoint_identity(before_cr) or not release_fence(
                    after_cr, (expected.generation, result.committed_generation)
                ):
                    raise ValueError("checkpoint or release changed")
        except Exception:
            raise failure(503, "E2B_PROTOTYPE_SUBMISSION_UNKNOWN") from None
        return {
            "protocol": PROTOCOL_V2,
            "sandboxId": sandbox_id,
            "namespace": self.namespace,
            "uid": after["uid"],
            "preGeneration": before["generation"],
            "generation": after["generation"],
            "state": after["state"],
            "previousExpiresAt": before["expiresAt"],
            "expiresAt": after["expiresAt"],
            "checkpointIdentity": actual_checkpoint,
        }

    def resume(self, sandbox_id: str, expected: ResumePrecondition):
        cr, observed = self._preimage(sandbox_id, expected, expected.expiresAt)
        if (
            observed["state"] != "Paused"
            or observed["desiredState"] != "Paused"
            or checkpoint_identity(cr) != expected.checkpointIdentity
        ):
            raise failure(412, "E2B_PROTOTYPE_PRECONDITION_FAILED")
        # 96e41031 clears the checkpoint on Ready. A Resumed condition does
        # not identify the actual restore source; input echo is not evidence.
        # Do not mutate until that authoritative native result is available.
        raise failure(503, "E2B_PROTOTYPE_RESUME_LINEAGE_UNAVAILABLE")
