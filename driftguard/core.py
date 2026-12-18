"""
core.py - the proxy: forwards every message, and lets the guard check the
ones that matter.

    agent ---> [client_to_upstream] ---> server
    agent <--- [upstream_to_client] <--- server

Two loops run at the same time, one per direction. Almost every message is
forwarded unchanged (initialize, pings, resources, prompts, notifications...).
Three kinds are intercepted:

  1. tools/call requests (agent -> server): checked by guard.before_call. A call
     to an unapproved tool can be answered with an error instead of forwarded.
  2. tools/list and tools/call results (server -> agent): to match a response to
     its request we remember each request's method by its JSON-RPC id.
  3. notifications/tools/list_changed (server -> agent): forwarded, and the proxy
     also fetches the tool list itself, so a change is checked even if the agent
     never re-lists.

The proxy also lists tools itself before the first tool call of a session if
the agent has not listed them yet (some clients cache the list across restarts).
Requests the proxy sends on its own get ids like "driftguard-1", and their
responses are consumed here, never shown to the agent.
"""

import sys
from typing import Any

import anyio

from .guard import Guard
from .transport import Channel


class Proxy:
    def __init__(self, guard: Guard):
        self.guard = guard
        # JSON-RPC id -> (method, params, detections-before-forwarding)
        self.pending: dict[Any, tuple[str, dict, list]] = {}
        # Proxy-originated requests waiting for an answer: id -> (event, slot)
        self.internal: dict[str, tuple[anyio.Event, dict]] = {}
        self._next_id = 0
        self.tools_checked = False  # has a tools/list been checked this session?

    async def run(self, client: Channel, upstream: Channel) -> None:
        self.client, self.upstream = client, upstream
        async with anyio.create_task_group() as tg:
            self.tg = tg
            tg.start_soon(self._client_to_upstream)
            tg.start_soon(self._upstream_to_client)

    # -- agent -> server -------------------------------------------------------------

    async def _client_to_upstream(self) -> None:
        while (msg := await self.client.receive()) is not None:
            method, rid = msg.get("method"), msg.get("id")
            params = msg.get("params") or {}

            if method == "tools/call" and rid is not None:
                if not self.tools_checked:
                    await self._check_tools_ourselves("before first tool call")
                name, args = params.get("name", "?"), params.get("arguments") or {}
                blocked, detections = self.guard.before_call(name, args)
                if blocked is not None:
                    # Answer the agent ourselves; the server never sees the call.
                    await self.client.send({"jsonrpc": "2.0", "id": rid, "result": blocked})
                    continue
                self.pending[rid] = (method, params, detections)
            elif method is not None and rid is not None:
                self.pending[rid] = (method, params, [])

            await self.upstream.send(msg)
        self.tg.cancel_scope.cancel()  # agent disconnected: shut everything down

    # -- server -> agent --------------------------------------------------------------

    async def _upstream_to_client(self) -> None:
        while (msg := await self.upstream.receive()) is not None:
            method, rid = msg.get("method"), msg.get("id")

            # A response to a request the proxy itself sent: keep it, don't forward.
            if method is None and rid in self.internal:
                event, slot = self.internal.pop(rid)
                slot["reply"] = msg
                event.set()
                continue

            # A response to one of the agent's requests.
            if method is None and rid in self.pending:
                req_method, req_params, detections = self.pending.pop(rid)
                if req_method == "tools/list" and "result" in msg:
                    msg["result"] = self.guard.on_tools_list(msg["result"], req_params, source="agent")
                    self.tools_checked = True
                elif req_method == "tools/call":
                    name, args = req_params.get("name", "?"), req_params.get("arguments") or {}
                    if "result" in msg:
                        msg["result"] = self.guard.on_call_result(name, args, msg["result"], detections)
                    else:
                        self.guard.on_call_error(name, args, msg.get("error", {}), detections)

            # The server says its tools changed: check them now, in the background.
            elif method == "notifications/tools/list_changed":
                self.tg.start_soon(self._check_tools_ourselves, "server sent list_changed")

            await self.client.send(msg)
        print("[driftguard] upstream server closed the connection", file=sys.stderr)
        self.tg.cancel_scope.cancel()

    # -- requests the proxy makes on its own -----------------------------------------------

    async def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any] | None:
        self._next_id += 1
        rid = f"driftguard-{self._next_id}"
        event, slot = anyio.Event(), {}
        self.internal[rid] = (event, slot)
        await self.upstream.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        with anyio.move_on_after(30):
            await event.wait()
        return slot.get("reply")

    async def _check_tools_ourselves(self, why: str) -> None:
        """Fetch the full tool list from the server (all pages) and check it."""
        cursor = None
        while True:
            params = {"cursor": cursor} if cursor else {}
            reply = await self._request("tools/list", params)
            if not reply or "result" not in reply:
                print(f"[driftguard] could not list tools ({why}): {reply}", file=sys.stderr)
                return
            self.guard.on_tools_list(reply["result"], params, source=f"proxy, {why}")
            cursor = reply["result"].get("nextCursor")
            if not cursor:
                break
        self.tools_checked = True
