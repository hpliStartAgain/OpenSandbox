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

"""Fork-only narrow helper inside the existing native management boundary."""

from datetime import datetime, timezone
import hashlib
import json
import re

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from opensandbox_server.services.fast_sandbox.cr_mapping import METADATA_PREFIX, sandbox_from_cr
from opensandbox_server.services.fast_sandbox.cr_reader import GROUP, PLURAL, VERSION
from opensandbox_server.services.fast_sandbox.service import FastSandboxService
from opensandbox_server.services.fast_sandbox.generated import fastpath_pb2 as pb2

PROTOCOL = "e2b-lifecycle-v1"
OWNERSHIP_KEYS = (
    "e2b-shim-managed",
    "e2b-shim-schema",
    "e2b-shim-adapter",
    "e2b-shim-revision",
    "e2b-shim-key-ver",
)
LABEL_VALUE = re.compile(r"[A-Za-z0-9](?:[-_.A-Za-z0-9]{0,61}[A-Za-z0-9])?\Z")
SANDBOX_ID = re.compile(r"fsb-[a-z0-9](?:[-a-z0-9]{0,57}[a-z0-9])?\Z")


def canonical_checkpoint_digest(value: object) -> str | None:
    """CheckpointStatus.artifactDigest is the SHA-256 of the manifest document."""
    if not isinstance(value, str):
        return None
    hex_digest = value.removeprefix("sha256:")
    if re.fullmatch(r"[0-9a-f]{64}", hex_digest) is None:
        return None
    return "sha256:" + hex_digest


def checkpoint_identity(cr: dict) -> str | None:
    checkpoint = (cr.get("status") or {}).get("runtime", {}).get("checkpoint")
    if not isinstance(checkpoint, dict):
        return None
    checkpoint_id = checkpoint.get("checkpointID")
    manifest_ref = checkpoint.get("manifestRef")
    digest = canonical_checkpoint_digest(checkpoint.get("artifactDigest"))
    if not (
        isinstance(checkpoint_id, str)
        and checkpoint_id
        and isinstance(manifest_ref, str)
        and manifest_ref
        and digest
    ):
        return None
    meta = cr["metadata"]
    raw = json.dumps(
        [PROTOCOL, meta["namespace"], meta["uid"], checkpoint_id, manifest_ref, digest],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def failure(status: int, code: str) -> HTTPException:
    # Never expose raw native exceptions, status messages or artifact fields.
    return HTTPException(
        status,
        detail={"code": code, "message": "Prototype lifecycle request failed."},
        headers={"Cache-Control": "no-store", "Should-Retry": "false"},
    )


class PausePrecondition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    namespace: str = Field(min_length=1, max_length=253)
    uid: str = Field(min_length=1, max_length=128)
    generation: int = Field(gt=0, le=9223372036854775806)


class LifecyclePrototype:
    def __init__(self, service: FastSandboxService, namespace: str):
        self.service, self.namespace = service, namespace

    def _read(self, sandbox_id: str) -> dict:
        if not sandbox_id.startswith("fsb-"):
            raise failure(404, "E2B_PROTOTYPE_NOT_FOUND")
        if not SANDBOX_ID.fullmatch(sandbox_id):
            raise failure(400, "E2B_PROTOTYPE_INVALID_ID")
        try:
            cr = self.service._kubernetes_client().get_custom_object(
                GROUP,
                VERSION,
                self.namespace,
                PLURAL,
                sandbox_id,
                use_cache=False,
                request_timeout=(3.0, 5.0),
            )
        except Exception:
            raise failure(503, "E2B_PROTOTYPE_READ_UNAVAILABLE") from None
        if cr is None:
            raise failure(404, "E2B_PROTOTYPE_NOT_FOUND")
        try:
            meta = cr["metadata"]
            if meta["namespace"] != self.namespace or meta["name"] != sandbox_id:
                raise ValueError("identity mismatch")
            if not isinstance(meta["uid"], str) or not meta["uid"]:
                raise ValueError("missing UID")
            if type(meta["generation"]) is not int or meta["generation"] < 1:
                raise ValueError("missing generation")
            self._project(cr)
        except Exception:
            raise failure(503, "E2B_PROTOTYPE_OBSERVATION_INVALID") from None
        return cr

    @staticmethod
    def _project(cr: dict) -> dict:
        meta, spec, status = cr["metadata"], cr["spec"], cr.get("status") or {}
        runtime = status.get("runtime") or {}
        generation = meta["generation"]
        placement = status.get("placement") or {}
        suspended = any(
            c.get("type") == "Suspended"
            and c.get("status") == "True"
            and c.get("observedGeneration") == generation
            for c in status.get("conditions") or []
        )
        release_observed = (
            spec.get("state") == "Paused"
            and runtime.get("state") == "Paused"
            and not meta.get("deletionTimestamp")
            and suspended
            and status.get("observedGeneration") == generation
            and not (meta.get("annotations") or {}).get("sandbox.fast.io/assignment")
            # ClearAssignment retains the placement attempt as a fence. Only
            # runtime bindings/recovery must be gone; do not infer task epochs.
            and not any(placement.get(k) for k in ("fastletName", "fastletPodUID", "recovery"))
        )
        identity = checkpoint_identity(cr) if release_observed else None
        sandbox = sandbox_from_cr(cr)
        if sandbox.expires_at is not None and sandbox.expires_at.tzinfo is None:
            raise ValueError("expiration must be timezone-aware")
        labels = meta.get("labels") or {}
        ownership = {
            k: labels[METADATA_PREFIX + k]
            for k in OWNERSHIP_KEYS
            if isinstance(labels.get(METADATA_PREFIX + k), str)
            and LABEL_VALUE.fullmatch(labels[METADATA_PREFIX + k])
        }
        return {
            "protocol": PROTOCOL,
            "sandboxId": meta["name"],
            "namespace": meta["namespace"],
            "uid": meta["uid"],
            "generation": generation,
            "expiresAt": sandbox.expires_at.isoformat().replace("+00:00", "Z")
            if sandbox.expires_at
            else None,
            "state": sandbox.status.state,
            "desiredState": spec.get("state")
            if spec.get("state") in ("Running", "Paused")
            else "Unknown",
            "deleting": bool(meta.get("deletionTimestamp")),
            "released": identity is not None,
            "checkpointIdentity": identity,
            "ownership": ownership,
        }

    def observe(self, sandbox_id: str) -> dict:
        return self._project(self._read(sandbox_id))

    @staticmethod
    def _valid_deadline(observation: dict) -> bool:
        value = observation["expiresAt"]
        return bool(
            value
            and datetime.fromisoformat(value.replace("Z", "+00:00")) > datetime.now(timezone.utc)
        )

    def pause(self, sandbox_id: str, expected: PausePrecondition) -> dict:
        if expected.namespace != self.namespace:
            raise failure(404, "E2B_PROTOTYPE_NOT_FOUND")
        cr = self._read(sandbox_id)
        before = self._project(cr)
        if (
            before["uid"] != expected.uid
            or before["generation"] != expected.generation
            or before["desiredState"] != "Running"
            or before["state"] != "Running"
            or cr.get("status", {}).get("runtime", {}).get("state") != "Ready"
            or before["deleting"]
            or not self._valid_deadline(before)
        ):
            raise failure(412, "E2B_PROTOTYPE_PRECONDITION_FAILED")
        try:
            receipt = self.service.fastpath_client.pause_sandbox(
                self.namespace,
                sandbox_id,
                expected_uid=expected.uid,
                expected_generation=expected.generation,
            )
        except Exception:
            # Includes generic native conflicts and unknown/lost responses.
            # Never retry, even when the caller repeats after a lost receipt.
            raise failure(503, "E2B_PROTOTYPE_SUBMISSION_UNKNOWN") from None
        try:
            identity = receipt.sandbox.identity
            if (
                identity.namespace != self.namespace
                or identity.name != sandbox_id
                or identity.uid != expected.uid
                or receipt.generation != expected.generation + 1
                or receipt.sandbox.state != pb2.SANDBOX_STATE_PAUSED
            ):
                raise ValueError("invalid receipt")
        except Exception:
            raise failure(503, "E2B_PROTOTYPE_RECEIPT_INVALID") from None
        try:
            after = self.observe(sandbox_id)
        except Exception:
            raise failure(503, "E2B_PROTOTYPE_SUBMISSION_UNKNOWN") from None
        if (
            after["uid"] != expected.uid
            or after["generation"] != receipt.generation
            or after["desiredState"] != "Paused"
            or after["deleting"]
            or not self._valid_deadline(after)
        ):
            raise failure(503, "E2B_PROTOTYPE_SUBMISSION_UNKNOWN")
        return {
            "protocol": PROTOCOL,
            "sandboxId": sandbox_id,
            "namespace": self.namespace,
            "uid": expected.uid,
            "preGeneration": expected.generation,
            "generation": receipt.generation,
        }
