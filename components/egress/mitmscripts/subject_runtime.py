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

"""Launcher-selected subject receiver and optional B3b-1 handshake experiment."""

from __future__ import annotations

import asyncio
from contextlib import suppress
import os
import sys
from typing import Any, Mapping, NoReturn

from revision_ipc import _valid_token
from subject_revision import SubjectError, SubjectRevisionOwner, valid_identity
from subject_revision_ipc import Server

_PREFIX = "OPENSANDBOX_EGRESS_SUBJECT_REVISION_"
_FIELDS = {
    "MODE", "SOCKET", "TOKEN", "CONTROL_GENERATION", "MAX_SUBJECTS",
    "MAX_SNAPSHOT_BYTES", "RETAINED_PAYLOAD_BUDGET",
}
_ADMISSION_FIELDS = {"TLS_ADMISSION", "TLS_CAPACITY", "PROCESS_TLS_CAPACITY",
                     "DRAIN_TIMEOUT_SECONDS"}
_H2_FIELDS = {"H2_SUBJECT_STREAMS", "H2_PROCESS_STREAMS"}
_ERROR = "credential proxy: invalid revision runtime configuration"
_owner: SubjectRevisionOwner | None = None
_server: Server | None = None
_admission_enabled = False
_transport_capture = None


def _fatal() -> NoReturn:
    # Script watcher exceptions can otherwise leave a listener without its addon.
    raise SystemExit(_ERROR) from None


def _configuration(environ: Mapping[str, str]) -> dict[str, Any]:
    values = {name[len(_PREFIX):]: value for name, value in environ.items()
              if name.startswith(_PREFIX)}
    fields = _FIELDS | _ADMISSION_FIELDS if "TLS_ADMISSION" in values else _FIELDS
    if "TLS_ADMISSION" in values and _H2_FIELDS.intersection(values):
        fields = fields | _H2_FIELDS
    if set(values) != fields or values["MODE"] != "subject-v2":
        _fatal()
    if (any(name.startswith("OPENSANDBOX_EGRESS_REVISION_") for name in environ)
            or not os.path.isabs(values["SOCKET"])
            or "\0" in values["SOCKET"] or len(os.fsencode(values["SOCKET"])) > 103
            or not _valid_token(values["TOKEN"])
            or not valid_identity(values["CONTROL_GENERATION"], 128)
            or "\0" in values["CONTROL_GENERATION"]):
        _fatal()
    for name in ("MAX_SUBJECTS", "MAX_SNAPSHOT_BYTES", "RETAINED_PAYLOAD_BUDGET"):
        text = values[name]
        if (not text.isascii() or not text.isdecimal() or len(text) > 19
                or not 0 < int(text) <= sys.maxsize or str(int(text)) != text):
            _fatal()
        values[name] = int(text)
    if "TLS_ADMISSION" in values:
        if values["TLS_ADMISSION"] != "true":
            _fatal()
        for name in {"TLS_CAPACITY", "PROCESS_TLS_CAPACITY"} | _H2_FIELDS.intersection(values):
            text = values[name]
            if (not text.isascii() or not text.isdecimal() or len(text) > 7
                    or not 1 <= int(text) <= 1 << 20 or str(int(text)) != text):
                _fatal()
            values[name] = int(text)
        text = values["DRAIN_TIMEOUT_SECONDS"]
        if (not text.isascii() or not text.isdecimal() or len(text) > 3
                or not 1 <= int(text) <= 300 or str(int(text)) != text):
            _fatal()
        values["DRAIN_TIMEOUT_SECONDS"] = int(text)
    return values


class _H2Capability:
    """Enable ALPN on the proxy loop after the launcher confirms this exact handoff."""

    def __init__(self, runtime, values):
        from mitmproxy import ctx
        from credential_bound_h2 import dependency_versions_supported
        if (not dependency_versions_supported() or ctx.options.connection_strategy != "lazy"
                or ctx.options.http2):
            _fatal()
        self.loop = asyncio.get_running_loop()
        self.runtime = runtime
        self.options = ctx.options
        self.receipt = dict(controlGeneration=values["CONTROL_GENERATION"], capability="bound-h2-v1",
                            subjectStreams=values["H2_SUBJECT_STREAMS"], processStreams=values["H2_PROCESS_STREAMS"])

    async def _activate(self):
        from credential_bound import validate_live_options
        validate_live_options(self.options)
        if self.runtime._closed or self.options.connection_strategy != "lazy":
            raise ValueError("subject H2 unavailable")
        self.options.update(http2=True)
        self.runtime.h2_enabled = True

    def confirm(self, payload):
        if (payload != self.receipt or type(payload.get("subjectStreams")) is not int
                or type(payload.get("processStreams")) is not int):
            raise SubjectError(409, "capability_mismatch")
        # The socket thread cannot mutate options or publish an adapter.
        future = asyncio.run_coroutine_threadsafe(self._activate(), self.loop)
        try:
            future.result(timeout=1)
        except Exception:
            future.cancel()
            raise SubjectError(503, "capability_unavailable") from None
        return self.receipt


def load(_loader: Any) -> None:
    global _owner, _server, _admission_enabled, _transport_capture
    if _owner is not None or _server is not None:
        _fatal()
    owner = server = runtime = capture = None
    try:
        values = _configuration(os.environ)
        admission = {}
        if "TLS_ADMISSION" in values:
            from credential_bound import validate_live_options
            from static_passthrough import ENV, parse_handoff

            validate_live_options()
            if os.environ.get("OPENSANDBOX_EGRESS_UPSTREAM_PROXY", "").strip():
                _fatal()
            admission = dict(tls_capacity=values["TLS_CAPACITY"],
                             process_tls_capacity=values["PROCESS_TLS_CAPACITY"],
                             static_passthrough=parse_handoff(os.environ.get(ENV)),
                             drain_timeout_seconds=values["DRAIN_TIMEOUT_SECONDS"])
        if _H2_FIELDS.issubset(values):
            admission["h2_stream_limits"] = (values["H2_SUBJECT_STREAMS"], values["H2_PROCESS_STREAMS"])
        owner = SubjectRevisionOwner(
            values["CONTROL_GENERATION"], max_subjects=values["MAX_SUBJECTS"],
            max_snapshot_bytes=values["MAX_SNAPSHOT_BYTES"],
            retained_payload_budget=values["RETAINED_PAYLOAD_BUDGET"],
            **admission,
        )
        if admission:
            import subject_admission
            from subject_http_origin import OriginClient
            path = (os.environ.get("OPENSANDBOX_CREDENTIAL_PROXY_SOCKET", "").strip()
                    or "/run/opensandbox/credential-proxy/active.sock")
            runtime = subject_admission.SubjectAdmissionRuntime(owner, OriginClient(path, values["TOKEN"]))
            capture = runtime.origin_client.capture
            capture.start()
            # Teardown is wired before the IPC socket can accept a command.
            owner.attach_teardown(runtime)
        capability = _H2Capability(runtime, values) if _H2_FIELDS.issubset(values) else None
        server = Server(owner, values["SOCKET"], values["TOKEN"],
                        request_timeout=1, max_concurrent_requests=4, h2_capability=capability)
        server.start()
        if runtime is not None:
            # One process-level drain loop, only when admission is enabled.
            runtime.start()
    except Exception:  # noqa: BLE001 - never expose a token or handoff in errors
        if capture is not None:
            capture.close()
        if runtime is not None:
            with suppress(Exception):
                runtime.close()
        if server is not None:
            with suppress(Exception):
                server.close()
        elif owner is not None:
            with suppress(Exception):
                owner.close()
        _fatal()
    _owner, _server, _transport_capture = owner, server, capture
    _admission_enabled = bool(admission)
    if _admission_enabled:
        import subject_admission
        subject_admission._runtime = runtime


def done() -> None:
    global _owner, _server, _admission_enabled, _transport_capture
    if _server is not None:
        if _admission_enabled:
            import subject_admission
            runtime = subject_admission._runtime
            if runtime is not None:
                # Stop sweeping before the owner deactivates its registries;
                # the proxy loop and handlers stay for owner teardown.
                runtime.close()
        try:
            _server.close()
        except Exception:  # noqa: BLE001 - cleanup failure remains fatal and retryable
            _fatal()
        if _transport_capture is not None:
            _transport_capture.close()
            _transport_capture = None
        _owner = _server = None
        if _admission_enabled:
            import subject_admission
            subject_admission._runtime = None
        _admission_enabled = False
