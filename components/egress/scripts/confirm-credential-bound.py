#!/usr/bin/env python3
# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0
"""Kubelet startup probe executed inside the managed egress container."""

import hmac
import http.client
import json
import os
import secrets
import sys


def confirmed():
    key = bytes.fromhex(os.environ["OPENSANDBOX_EGRESS_MODE_READBACK_KEY"])
    if len(key) != 32:
        return False
    challenge = secrets.token_hex(32)

    def mac(message):
        return hmac.digest(key, ("opensandbox/sidecar-mode/v1/" + message).encode("ascii"), "sha256").hex()

    conn = http.client.HTTPConnection("127.0.0.1", 18080, timeout=0.5)
    try:
        conn.request("GET", "/credential-proxy/interception-mode", headers={
            "OpenSandbox-Mode-Challenge": challenge,
            "OpenSandbox-Mode-Authorization": mac("request\n" + challenge),
        })
        response = conn.getresponse()
        proof = response.getheader("OpenSandbox-Mode-Proof", "")
        if response.status != 200 or not hmac.compare_digest(proof, mac("response\n" + challenge + "\ncredential-bound")):
            return False
        body = response.read(257)
        return len(body) <= 256 and json.loads(body) == {"interceptionMode": "credential-bound"}
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        sys.exit(0 if confirmed() else 1)
    except (KeyError, OSError, ValueError, TypeError, http.client.HTTPException):
        sys.exit(1)
