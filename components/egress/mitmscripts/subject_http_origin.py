# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0

"""Trusted transparent HTTP inputs, captured before mitmproxy rewrites a flow."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import threading
import time
import weakref

from revision_ipc import _to_wire


class TransportCapture:
    """Install only for a launched credential admission receiver on the pinned mitmproxy ABI."""

    def __init__(self):
        self._restore = None
        self._accepted = weakref.WeakKeyDictionary()
        self._lock = threading.Lock()

    def start(self):
        try:
            from mitmproxy import version
            from mitmproxy.net.http import http1
        except ImportError:
            return
        if version.VERSION != "11.0.2" or not hasattr(time, "CLOCK_BOOTTIME"):
            return
        original_accept = socket.socket.accept
        original_read = http1.read_request_head

        def accept(listener):
            if listener.family not in (socket.AF_INET, socket.AF_INET6):
                return original_accept(listener)
            # Timestamp BEFORE accept(2). An event loop delay between accepting
            # the socket and constructing a mitmproxy Client cannot backdate DNS.
            stamp = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            conn, peer = original_accept(listener)
            with self._lock:
                if len(self._accepted) < 8192:
                    self._accepted[conn] = stamp
            return conn, peer

        def read_head(lines):
            request = original_read(lines)
            # Transparent HttpStream rewrites the scheme and dial address.
            # Preserve only identity fields, never a copy of request headers.
            hosts = request.headers.get_all("host")
            if len(hosts) == 1 and len(hosts[0]) <= 260:
                request._opensandbox_http_wire = (request.data.scheme, request.data.authority, hosts[0])
            return request

        socket.socket.accept = accept
        http1.read_request_head = read_head

        def restore():
            if socket.socket.accept is accept:
                socket.socket.accept = original_accept
            if http1.read_request_head is read_head:
                http1.read_request_head = original_read

        self._restore = restore

    def close(self):
        if self._restore is not None:
            self._restore()
            self._restore = None

    def take(self, client, proxyserver):
        if self._restore is None:
            return None
        from mitmproxy import platform
        from mitmproxy.proxy.mode_specs import TransparentMode
        # Use the *same* accepted socket object. File descriptors, peer
        # addresses, and request fields can all be reused by later connections.
        try:
            handler = proxyserver.connections.get(client.id)
            if handler is None or handler.client is not client:
                return None
            writer = handler.transports[client].writer
            sock = writer.get_extra_info("socket")._sock
            with self._lock:
                stamp = self._accepted.pop(sock, None)
            if stamp is None or not isinstance(client.proxy_mode, TransparentMode):
                return None
            address = platform.original_addr(sock)
            host, port = address
            if (client.sockname != address or client.peername[:2] != sock.getpeername()[:2]
                    or port != 80 or "%" in host):
                return None
            return (str(ipaddress.ip_address(host)), 80), stamp
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            return None


class OriginClient:
    def __init__(self, path, token):
        self.capture = TransportCapture()
        self._path = path
        self._token = token
        self._slots = asyncio.Semaphore(64)

    async def allows(self, member, revision, host):
        if self._slots.locked():
            return False
        async with self._slots:
            try:
                return await asyncio.wait_for(self._check(member, revision, host), timeout=1.0)
            except (OSError, EOFError, ValueError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                return False

    async def _check(self, member, revision, host):
        (ip, port), accepted = member.http_origin
        destination = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        check = {
            "revision": _to_wire(revision), "destination": destination,
            "acceptedBootNanos": accepted, "host": host,
        }
        if member.target is not None:
            check.update(subjectKey=member.target.subject_key, source=member.address)
        data = json.dumps(check, separators=(",", ":")).encode("ascii")
        reader, writer = await asyncio.open_unix_connection(self._path, limit=4096)
        try:
            writer.write((
                "POST /credential-vault/_http-origin HTTP/1.1\r\nHost: local\r\n"
                f"Authorization: Bearer {self._token}\r\nContent-Length: {len(data)}\r\n"
                "Content-Type: application/json\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + data)
            await writer.drain()
            headers = await reader.readuntil(b"\r\n\r\n")
            return headers.split(b"\r\n", 1)[0] == b"HTTP/1.1 204 No Content"
        finally:
            writer.close()
