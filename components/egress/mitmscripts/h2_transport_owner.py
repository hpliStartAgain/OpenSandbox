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

"""Event-loop ownership of HTTP/2 adapters and their upstream transports.

The host runtime owns connection admission and the proxy loop. It supplies
token_for(client), _connection_for_token(token) and _release_client(client).
An adapter owns its client until both sides of its transport have settled.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from typing import Any

from tls_registry import AdmissionToken

_H2_PROCESS_EXIT_CODE = 86
_H2_OWNERSHIP_EXIT_CODE = 87
_ABSENT = object()
_H2_OWNERSHIP_ERROR = "credential proxy: unverified H2 transport ownership"


def _exact_entry(mapping: Any, key: Any, value: Any) -> bool:
    return any(k is key and v is value for k, v in mapping.items())


def _layer_chain(root: Any) -> Any:
    """Read the pinned dependency's actual ancestry, without changing layers."""
    from mitmproxy.proxy import layer

    seen: set[int] = set()
    while root is not None:
        if id(root) in seen:
            raise ValueError(_H2_OWNERSHIP_ERROR)
        seen.add(id(root))
        yield root
        root = root.layer if isinstance(root, layer.NextLayer) else getattr(root, "child_layer", None)


@dataclass(eq=False)
class _H2Transport:
    """One current upstream task, retained only while cleanup needs its proof."""

    adapter: Any
    root: Any
    handler: Any
    client: Any
    connection: Any
    owner: Any
    task: asyncio.Task
    token: AdmissionToken
    connected_io: Any = None
    connect_error_io: Any = None
    close_io: Any = None
    disconnected_hook_seen: bool = False
    close_consumed: bool = False
    confirmed_writer: Any = None
    terminal: bool = False


class H2TransportOwner:
    def _init_h2_transports(self) -> None:
        # H2 protocol state belongs to one in-loop adapter per tracked client.
        # Transport observations are current tasks, never a request history.
        self._h2: dict[int, tuple[Any, Any]] = {}
        self._h2_transports: dict[asyncio.Task, _H2Transport] = {}
        self._h2_disconnected: set[int] = set()
        self._h2_wakeup_hooks: dict[int, tuple[Any, Any, Any, set]] = {}
        self._h2_closing_hooks = {}
        self._h2_exit_started = False

    def h2_for(self, client_conn: Any) -> Any:
        with self._lock:
            entry = self._h2.get(id(client_conn))
            return None if entry is None or entry[0] is not client_conn else entry[1]

    def attach_h2(self, client_conn: Any, adapter: Any) -> bool:
        """Attach an unstarted instance to the same tracked TLS admission."""
        from mitmproxy.proxy.layers.http import HttpLayer
        from mitmproxy.proxy.layers.http._http2 import Http2Server

        if (
            not self._on_h2_loop()
            or not isinstance(adapter, Http2Server)
            or adapter.runtime is not self
            or not isinstance(adapter.http_layer, HttpLayer)
            or adapter.context.client is not client_conn
            or adapter.http_layer.context.client is not client_conn
            or not _exact_entry(adapter.http_layer.connections, client_conn, adapter)
            or self.token_for(client_conn) is not adapter.token
            or self._connection_for_token(adapter.token) is not client_conn
        ):
            raise ValueError(_H2_OWNERSHIP_ERROR)
        with self._lock:
            if self._closed or id(client_conn) in self._h2_disconnected:
                raise ValueError(_H2_OWNERSHIP_ERROR)
            previous = self._h2.get(id(client_conn))
            if previous is not None and previous != (client_conn, adapter):
                raise ValueError(_H2_OWNERSHIP_ERROR)
            self._h2[id(client_conn)] = (client_conn, adapter)
        return True

    def _h2_handler(self, adapter: Any) -> Any:
        from mitmproxy.proxy import server

        client, root = adapter.context.client, adapter.http_layer
        handler = getattr(self._proxyserver, "connections", {}).get(client.id)
        if not (
            self._on_h2_loop() and not self._closed
            and self.h2_for(client) is adapter
            and self.token_for(client) is adapter.token
            and self._connection_for_token(adapter.token) is client
            and isinstance(handler, server.ConnectionHandler)
            and handler.client is client and root.context.client is client
            and any(node is root for node in _layer_chain(handler.layer))
            and _exact_entry(root.connections, client, adapter)
        ):
            raise ValueError(_H2_OWNERSHIP_ERROR)
        return handler

    def filter_h2_wakeups(self, adapter: Any) -> None:
        """Filter only this adapter's ordinary, dependency-registered wakeup.

        Poll in the existing wakeup task without delivering no-op server events:
        those events reset the dependency watchdog even without network traffic.
        Neither command routing maps nor dependency classes are patched.
        """
        handler = self._h2_handler(adapter)
        key = id(adapter.context.client)
        installed = self._h2_wakeup_hooks.get(key)
        if installed is not None:
            if installed[0] is not handler or handler.wakeup is not installed[2]:
                raise ValueError(_H2_OWNERSHIP_ERROR)
            return
        from mitmproxy.proxy import server

        previous = handler.__dict__.get("wakeup", _ABSENT)
        original = handler.wakeup
        if (getattr(original, "__self__", None) is not handler
                or getattr(original, "__func__", None) is not server.ConnectionHandler.wakeup):
            raise ValueError(_H2_OWNERSHIP_ERROR)
        tasks: set[asyncio.Task] = set()

        async def wakeup(request):
            from mitmproxy.proxy import events

            if request is not adapter._wakeup:
                await original(request)
                return
            task = asyncio.current_task()
            tasks.add(task)
            try:
                while True:
                    # Preserve the dependency's initial suspension and its
                    # registration/cancellation ordering, even for fast tasks.
                    await asyncio.sleep(request.delay)
                    if adapter.client_closed or adapter.close_started:
                        return
                    if (request is not adapter._wakeup
                            or handler.wakeup is not wakeup
                            or self._h2_handler(adapter) is not handler):
                        raise ValueError(_H2_OWNERSHIP_ERROR)
                    if adapter.maintenance_needed():
                        handler.wakeup_timer.discard(task)
                        await handler.server_event(events.Wakeup(request))
                        return
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - never silently lose drain checks
                self._block_h2_cleanup(adapter)
            finally:
                tasks.discard(task)
                handler.wakeup_timer.discard(task)

        handler.wakeup = wakeup
        self._h2_wakeup_hooks[key] = (handler, previous, wakeup, tasks)

    def _restore_h2_wakeups(self, client: Any) -> None:
        installed = self._h2_wakeup_hooks.pop(id(client), None)
        if installed is None:
            return
        handler, previous, wrapper, tasks = installed
        if handler.wakeup is wrapper:
            if previous is _ABSENT:
                del handler.wakeup
            else:
                handler.wakeup = previous
        for task in tuple(tasks):
            task.cancel()

    def client_disconnected(self, client_conn: Any) -> None:
        """Fence immediately; H2 keeps ownership until upstream cleanup is proven."""
        if client_conn is None:
            return
        adapter = self.h2_for(client_conn)
        if adapter is not None:
            self._restore_h2_wakeups(client_conn)
            self._h2_disconnected.add(id(client_conn))
            adapter.on_client_disconnected()
            try:
                if not self._on_h2_loop():
                    raise ValueError(_H2_OWNERSHIP_ERROR)
                if getattr(adapter, "_stream_budget", None) is not None:
                    # The pinned handler can deregister before its hook tasks
                    # finish. Retain this exact instance through their callbacks.
                    handler = self._h2_handler(adapter)
                    self._h2_closing_hooks[id(adapter)] = (handler, set())
                # A completed request may have just released its handle while
                # its idle transport is still live. Include observed tasks too.
                for conn, owner in adapter.owned_upstreams():
                    self._observe_h2(adapter, conn, owner)
                for item in tuple(self._h2_transports.values()):
                    if item.adapter is not adapter or item.terminal:
                        continue
                    if not item.close_consumed:
                        self._close_h2_in_hook(item)
                    elif item.task.done():
                        self._h2_task_done(item, item.task)
                self._release_h2_if_terminal(adapter)
            except Exception:  # noqa: BLE001 - unknown cleanup is never success
                self._block_h2_cleanup(adapter)
            return
        self._release_client(client_conn)

    def _on_h2_loop(self) -> bool:
        try:
            return self._loop is not None and asyncio.get_running_loop() is self._loop
        except RuntimeError:
            return False

    def _h2_ownership_current(self, item: _H2Transport) -> bool:
        """D3 is tied to the currently registered handler and actual child graph."""
        from mitmproxy.connection import Server
        from mitmproxy.proxy import server
        from mitmproxy.proxy.layers.http import HttpClient

        try:
            root = item.root
            return (
                self._on_h2_loop()
                and self.token_for(item.client) is item.token
                and self._connection_for_token(item.token) is item.client
                and self.h2_for(item.client) is item.adapter
                and item.adapter.runtime is self
                and item.adapter.http_layer is root
                and item.adapter.token is item.token
                and self._proxyserver.connections.get(item.client.id) is item.handler
                and isinstance(item.handler, server.ConnectionHandler)
                and item.handler.client is item.client
                and root.context.client is item.client
                and item.adapter.context.client is item.client
                and any(node is root for node in _layer_chain(item.handler.layer))
                and _exact_entry(root.connections, item.client, item.adapter)
                and isinstance(item.connection, Server)
                and item.connection.transport_protocol == "tcp"
                and _exact_entry(root.connections, item.connection, item.owner)
                and all(node.context.client is item.client for node in _layer_chain(item.owner))
                and sum(
                    isinstance(node, HttpClient) and node.context.server is item.connection
                    for node in _layer_chain(item.owner)
                ) == 1
                and item.task.get_loop() is self._loop
            )
        except Exception:  # noqa: BLE001 - stale or unsupported ancestry
            return False

    def _observe_h2(self, adapter: Any, conn: Any, owner: Any) -> _H2Transport:
        from mitmproxy.proxy import server

        if not self._on_h2_loop():
            raise ValueError(_H2_OWNERSHIP_ERROR)
        client = adapter.context.client
        handler = self._proxyserver.connections.get(client.id)
        if not isinstance(handler, server.ConnectionHandler):
            raise ValueError(_H2_OWNERSHIP_ERROR)  # noqa: TRY004 - unavailable owner
        # A verified terminal task can remain only for current active handles.
        for item in self._h2_transports.values():
            if item.adapter is adapter and item.connection is conn and item.owner is owner:
                if not self._h2_ownership_current(item):
                    raise ValueError(_H2_OWNERSHIP_ERROR)
                current = handler.transports.get(conn)
                if current is not None and (
                    not _exact_entry(handler.transports, conn, current)
                    or current.handler is not item.task
                ):
                    raise ValueError(_H2_OWNERSHIP_ERROR)
                return item
        current = handler.transports.get(conn)
        if (
            current is None
            or not _exact_entry(handler.transports, conn, current)
            or not isinstance(current.handler, asyncio.Task)
        ):
            raise ValueError(_H2_OWNERSHIP_ERROR)
        item = _H2Transport(
            adapter=adapter, root=adapter.http_layer, handler=handler, client=client,
            connection=conn, owner=owner, task=current.handler,
            token=adapter.token,
        )
        if not self._h2_ownership_current(item):
            raise ValueError(_H2_OWNERSHIP_ERROR)
        if item.task in self._h2_transports:
            raise ValueError(_H2_OWNERSHIP_ERROR)
        self._h2_transports[item.task] = item
        item.task.add_done_callback(lambda completed: self._h2_task_done(item, completed))
        return item

    def prepare_h2_close(self, adapter: Any, conn: Any, owner: Any) -> _H2Transport:
        """Capture the exact upstream task before yielding normal CloseConnection."""
        item = self._observe_h2(adapter, conn, owner)
        current = item.handler.transports.get(conn)
        if current is None or current.handler is not item.task:
            raise ValueError(_H2_OWNERSHIP_ERROR)
        item.close_io = current
        return item

    def h2_close_consumed(self, item: _H2Transport) -> None:
        """Called only after the dependency resumes a yielded close command."""
        if (
            self._h2_transports.get(item.task) is not item
            or not self._h2_ownership_current(item)
            or item.close_io is None
        ):
            raise ValueError(_H2_OWNERSHIP_ERROR)
        item.close_consumed = True
        if item.task.done():
            self._h2_task_done(item, item.task)

    def _close_h2_in_hook(self, item: _H2Transport) -> None:
        # ClientDisconnectedHook cannot yield protocol commands. This is the
        # dispatcher's same synchronous entry; an exception is NOT consumption.
        self.prepare_h2_close(item.adapter, item.connection, item.owner)
        item.handler.close_connection(item.connection, False)
        self.h2_close_consumed(item)

    def _server_h2_hook(self, data: Any, phase: str) -> None:
        adapter = self.h2_for(data.client)
        if adapter is None:
            return
        try:
            owner = next(
                owner for conn, owner in adapter.http_layer.connections.items()
                if conn is data.server
            )
            item = self._observe_h2(adapter, data.server, owner)
            if asyncio.current_task() is not item.task:
                raise ValueError(_H2_OWNERSHIP_ERROR)
            if phase == "connect":
                # Cache each active request's exact pending command association
                # before fast connect failure removes that command. The stale
                # transparent flow.server_conn is not a replacement identity.
                if not any(
                    conn is item.connection and candidate is item.owner
                    for conn, candidate in adapter.owned_upstreams()
                ):
                    raise ValueError(_H2_OWNERSHIP_ERROR)
            elif phase == "connected":
                current = item.handler.transports.get(item.connection)
                if current is None or current.handler is not item.task:
                    raise ValueError(_H2_OWNERSHIP_ERROR)
                item.connected_io = current
            elif phase == "connect_error":
                current = item.handler.transports.get(item.connection)
                if (
                    current is None or current.handler is not item.task
                    or current.writer is not None
                    or item.connection.timestamp_tcp_setup is not None
                    or not item.connection.error
                ):
                    raise ValueError(_H2_OWNERSHIP_ERROR)
                item.connect_error_io = current
            elif phase == "disconnected":
                item.disconnected_hook_seen = True
        except Exception:  # noqa: BLE001 - unknown cleanup is retained and fenced
            self._block_h2_cleanup(adapter)

    def server_connect(self, data: Any) -> None:
        self._server_h2_hook(data, "connect")

    def server_connected(self, data: Any) -> None:
        self._server_h2_hook(data, "connected")

    def server_connect_error(self, data: Any) -> None:
        self._server_h2_hook(data, "connect_error")

    def server_disconnected(self, data: Any) -> None:
        self._server_h2_hook(data, "disconnected")

    def _h2_task_done(self, item: _H2Transport, completed: Any) -> None:
        """Read current IO on the owning loop; never run a protocol generator."""
        from mitmproxy.connection import ConnectionState

        if (
            self._h2_exit_started
            or self._h2_transports.get(item.task) is not item
            or completed is not item.task
            or not item.task.done()
            or not self._on_h2_loop()
        ):
            return
        # Released/replaced admissions make this callback stale. An admission
        # still owned by this runtime cannot silently retain capacity when its
        # completed task's physical ownership proof has become unverifiable.
        if (self.h2_for(item.client) is not item.adapter
                or self.token_for(item.client) is not item.token
                or self._connection_for_token(item.token) is not item.client):
            return
        if not self._h2_ownership_current(item):
            self._block_h2_cleanup(item.adapter)
            return
        current = item.handler.transports.get(item.connection)
        if current is not None and (
            not _exact_entry(item.handler.transports, item.connection, current)
            or current.handler is not item.task
        ):
            self._block_h2_cleanup(item.adapter)
            return
        if item.confirmed_writer is not None:
            item.terminal = current is None or current.writer is item.confirmed_writer
        elif current is None:
            io = item.connected_io or item.close_io
            item.terminal = bool(
                item.disconnected_hook_seen
                and io is not None
                and isinstance(io.writer, asyncio.StreamWriter)
                and io.writer.is_closing()
                and item.connection.state is ConnectionState.CLOSED
            )
        elif current.handler is item.task and current.writer is None:
            cancelled_before_connect = item.close_consumed and item.task.cancelled()
            failed_before_connect = (
                item.connect_error_io is current
                and bool(item.connection.error)
                and not item.task.cancelled()
                and item.task.exception() is None
            )
            item.terminal = bool(
                (cancelled_before_connect or failed_before_connect)
                and item.connection.timestamp_tcp_setup is None
                and item.connection.state is ConnectionState.CLOSED
            )
        elif (
            item.close_consumed
            and current.handler is item.task
            and isinstance(current.writer, asyncio.StreamWriter)
            and not current.writer.is_closing()
            and item.connection.state is ConnectionState.CLOSED
        ):
            self._h2_open_writer(item, current)
            return
        if item.terminal:
            self.prune_h2_transports(item.adapter)
            self._release_h2_if_terminal(item.adapter)
        else:
            self._block_h2_cleanup(item.adapter)

    def h2_transport_known_terminal(self, adapter: Any, conn: Any, owner: Any) -> bool:
        """Read existing terminal proof without observing tasks or releasing state."""
        return any(
            item.adapter is adapter and item.connection is conn and item.owner is owner
            and item.terminal and self._h2_ownership_current(item)
            for item in self._h2_transports.values()
        )

    def h2_transport_terminal(self, adapter: Any, conn: Any, owner: Any) -> bool:
        try:
            item = self._observe_h2(adapter, conn, owner)
        except ValueError:
            return False
        if item.task.done():
            self._h2_task_done(item, item.task)
        return item.terminal

    def prune_h2_transports(self, adapter: Any) -> None:
        """Drop terminal proof once no active request needs it; retain live IO."""
        if not self._on_h2_loop():
            raise ValueError(_H2_OWNERSHIP_ERROR)
        try:
            active = tuple(adapter.owned_upstreams())
        except Exception:  # noqa: BLE001
            self._block_h2_cleanup(adapter)
            return
        for task, item in tuple(self._h2_transports.items()):
            if item.adapter is adapter and item.terminal and not any(
                conn is item.connection and owner is item.owner for conn, owner in active
            ):
                self._h2_transports.pop(task)

    def _release_h2_if_terminal(self, adapter: Any) -> None:
        client = adapter.context.client
        if (
            id(client) not in self._h2_disconnected
            or self._h2_exit_started
            or self.h2_for(client) is not adapter
            or self.token_for(client) is not adapter.token
        ):
            return
        closing = self._h2_closing_hooks.get(id(adapter))
        if closing is not None:
            handler, tracked = closing
            def completed(task):
                tracked.discard(task)
                self._release_h2_if_terminal(adapter)
            for task in tuple(handler.hook_tasks):
                if not task.done() and task not in tracked:
                    tracked.add(task)
                    task.add_done_callback(completed)
            if tracked or adapter.resolver_pending():
                return
        if any(item.adapter is adapter and not item.terminal for item in self._h2_transports.values()):
            return
        # Each still-associated active upstream must have its own terminal proof.
        try:
            for conn, owner in adapter.owned_upstreams():
                if not any(
                    item.adapter is adapter and item.connection is conn
                    and item.owner is owner and item.terminal
                    for item in self._h2_transports.values()
                ):
                    return
        except Exception:  # noqa: BLE001
            self._block_h2_cleanup(adapter)
            return
        for task, item in tuple(self._h2_transports.items()):
            if item.adapter is adapter:
                self._h2_transports.pop(task)
        with self._lock:
            self._h2.pop(id(client), None)
        self._h2_disconnected.discard(id(client))
        self._h2_closing_hooks.pop(id(adapter), None)
        self._release_client(client)

    def _h2_open_writer(self, item: _H2Transport, current: Any) -> None:
        # The single-subject sidecar replaces the child immediately.
        self._h2_exit_started = True
        os._exit(_H2_PROCESS_EXIT_CODE)

    def _block_h2_cleanup(self, adapter: Any) -> None:
        # Unverifiable cleanup is a distinct fatal recovery condition, not D3's
        # proven current-writer defect. Do not release unproven resources or
        # leave a healthy-looking process holding their budgets indefinitely.
        if self._h2_exit_started:
            return
        self._h2_exit_started = True
        os._exit(_H2_OWNERSHIP_EXIT_CODE)
