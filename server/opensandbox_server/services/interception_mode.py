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

"""Authenticated sidecar readback for one sandbox detail request."""

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field

import anyio
import httpx

from opensandbox_server.api.schema import CredentialProxyStatus

MODE_ENTRYPOINT = "/opt/opensandbox-egress/start-credential-bound.sh"
MODE_CHECK = "/opt/opensandbox-egress/confirm-credential-bound.py"
MODE_STATE_PATH = "/var/lib/opensandbox-egress-startup"
MODE_KEY_ENV = "OPENSANDBOX_EGRESS_MODE_READBACK_KEY"
_MODE = "credential-bound"


@dataclass(frozen=True)
class ModeReadbackTarget:
    endpoint: str
    key: str = field(repr=False)


def new_mode_readback_key() -> str:
    return secrets.token_hex(32)


async def read_interception_mode(target: ModeReadbackTarget) -> CredentialProxyStatus | None:
    if not re.fullmatch("[0-9a-f]{64}", target.key):
        return None
    key = bytes.fromhex(target.key)
    challenge = secrets.token_hex(32)

    def sign(message: str) -> str:
        return hmac.new(
            key, ("opensandbox/sidecar-mode/v1/" + message).encode("ascii"), hashlib.sha256
        ).hexdigest()

    headers = {
        "OpenSandbox-Mode-Challenge": challenge,
        "OpenSandbox-Mode-Authorization": sign("request\n" + challenge),
        "Accept-Encoding": "identity",
    }
    url = f"http://{target.endpoint}/credential-proxy/interception-mode"
    try:
        with anyio.fail_after(0.5):
            async with httpx.AsyncClient(trust_env=False, follow_redirects=False) as client:
                async with client.stream("GET", url, headers=headers) as response:
                    if response.status_code != 200:
                        return None
                    proof = response.headers.get("OpenSandbox-Mode-Proof", "")
                    if not re.fullmatch("[0-9a-f]{64}", proof) or not hmac.compare_digest(
                        proof, sign(f"response\n{challenge}\n{_MODE}")
                    ):
                        return None
                    body = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(chunk) + len(body) > 256:
                            return None
                        body.extend(chunk)
                    if json.loads(body) == {"interceptionMode": _MODE}:
                        return CredentialProxyStatus(interception_mode="credential-bound")
    except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, ValueError, UnicodeError):
        pass
    return None
