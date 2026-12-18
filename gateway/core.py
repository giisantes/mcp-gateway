"""
core.py - the gateway: forwards messages between the agent and one or more
real MCP servers ("upstreams"), and lets each server's guard check the ones
that matter.

    agent ---> [_from_client] ---> upstream "notes"
                               \--> upstream "metrics"
    agent <--- [_from_upstream, one loop per upstream] <--- each upstream

Two modes, chosen on the command line (see proxy.py):

  single  python proxy.py --upstream "python rugpull_server.py"
          One upstream. Tool names are unchanged and every message is forwarded
          as-is (initialize, pings, resources, prompts, notifications...).

  multi   python proxy.py --upstream notes="python notes.py" --upstream metrics="..."
          Several upstreams in ONE process, so the gateway sees data moving
          between servers. Each tool is shown to the agent as "<server>__<tool>"
          (e.g. notes__read_note) and each call is routed by that prefix. The
          server names come from the command line, never from the servers.
          The gateway answers initialize, ping and tools/list itself. Other
          requests (resources, prompts, sampling...) are refused with an error:
          merging them across servers is out of scope for the PoC.

In both modes three kinds of message are intercepted:

  1. tools/call requests (agent -> server): checked by layer 4 (outbound.py,
     shared by all servers) and that server's guard.before_call. A blocked call
     is answered with an error, not forwarded.
  2. tools/list and tools/call results (server -> agent): to match a response to
     its request we remember each request's method by its JSON-RPC id. Tool
     descriptions and the results the agent receives are also handed to layer 4,
     which remembers them to spot data moving to another server.
  3. notifications/tools/list_changed (server -> agent): forwarded, and the
     gateway also fetches the tool list itself, so a change is checked even if
     the agent never re-lists.

The gateway also lists a server's tools itself before the first call to it if
the agent has not listed them yet (some clients cache the list across restarts).
Requests the gateway sends on its own get ids like "gateway-1", and their
responses are consumed here, never shown to the agent.

Fail closed: if the agent or ANY upstream disconnects, the whole gateway stops.
"""

import sys
from typing import Any

import anyio

from . import __version__
from .audit import AuditEvent
from .guard import Guard
from .outbound import Outbound
from .transport import Channel

SEP = "__"  # "<server>__<tool>"; proxy.py forbids "__" in server names so the split is unambiguous


class Upstream:
    """One real MCP server behind the gateway, with its own guard (layers 1-3)."""

    def __init__(self, name: str, channel: Channel, guard: Guard, outbound: Outbound):
        self.name = name
        self.channel = channel
        self.guard = guard
        self.outbound = outbound  # layer 4, shared by every upstream
        # JSON-RPC id -> (method, params, detections-before-forwarding)
        self.pending: dict[Any, tuple[str, dict, list]] = {}
        # Gateway-originated requests waiting for an answer: id -> (event, slot)
        self.internal: dict[str, tuple[anyio.Event, dict]] = {}
        self._next_id = 0
        self.tools_checked = False  # has a tools/list been checked this session?

    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any] | None:
        """Send a request of our own and wait (max 30 s) for the reply."""
        self._next_id += 1
        rid = f"gateway-{self._next_id}"
        event, slot = anyio.Event(), {}
        self.internal[rid] = (event, slot)
        await self.channel.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        with anyio.move_on_after(30):
            await event.wait()
        return slot.get("reply")

    async def list_and_check(self, why: str) -> list[dict[str, Any]]:
        """Fetch the full tool list (all pages), check it, return what the agent may see."""
        visible, cursor = [], None
        while True:
            params = {"cursor": cursor} if cursor else {}
            reply = await self.request("tools/list", params)
            if not reply or "result" not in reply:
                print(f"[gateway] could not list tools of '{self.name}' ({why}): {reply}", file=sys.stderr)
                return visible
            visible += self.guard.on_tools_list(reply["result"], params, source=f"proxy, {why}")["tools"]
            cursor = reply["result"].get("nextCursor")
            if not cursor:
                break
        self.tools_checked = True
        self.outbound.remember_tools(self.name, visible)
        return visible


class Proxy:
    def __init__(self, upstreams: list[Upstream], prefixed: bool):
        self.upstreams = {u.name: u for u in upstreams}
        self.prefixed = prefixed  # True = multi mode ("<server>__<tool>" names)
        self.failed = False  # set when a server dies or fails to start; proxy.py exits with 1

    async def run(self, client: Channel) -> None:
        self.client = client
        async with anyio.create_task_group() as tg:
            self.tg = tg
            tg.start_soon(self._from_client)
            for upstream in self.upstreams.values():
                tg.start_soon(self._from_upstream, upstream)

    async def _reply(self, rid: Any, result: dict[str, Any] | None = None, error: str | None = None,
                     code: int = -32601) -> None:
        """Answer one of the agent's requests ourselves."""
        msg = {"jsonrpc": "2.0", "id": rid}
        msg.update({"error": {"code": code, "message": error}} if error else {"result": result})
        await self.client.send(msg)

    # -- agent -> servers ------------------------------------------------------------

    async def _from_client(self) -> None:
        while (msg := await self.client.receive()) is not None:
            method, rid = msg.get("method"), msg.get("id")
            params = msg.get("params") or {}
            if method == "tools/call" and rid is not None:
                await self._tool_call(msg, rid, params)
            elif not self.prefixed:
                # Single mode: forward everything else unchanged, as before.
                only = next(iter(self.upstreams.values()))
                if method is not None and rid is not None:
                    only.pending[rid] = (method, params, [])
                await only.channel.send(msg)
            else:
                await self._gateway_handles(msg, method, rid, params)
        self.tg.cancel_scope.cancel()  # agent disconnected: shut everything down

    def _route(self, name: str) -> tuple[Upstream | None, str]:
        """Exposed tool name -> (upstream, the tool's real name on that server)."""
        if not self.prefixed:
            return next(iter(self.upstreams.values())), name
        server, sep, tool = name.partition(SEP)
        return (self.upstreams.get(server), tool) if sep else (None, name)

    async def _tool_call(self, msg: dict[str, Any], rid: Any, params: dict[str, Any]) -> None:
        name = params.get("name", "?")
        upstream, tool = self._route(name)
        if upstream is None:
            print(f"[gateway] call to unknown tool {name!r} refused", file=sys.stderr)
            await self._reply(rid, error=f"unknown tool {name!r}", code=-32602)
            return
        if not upstream.tools_checked:
            await upstream.list_and_check("before first tool call")
        args = params.get("arguments") or {}
        # Layer 4 (skipped for a hidden tool, which is refused anyway, so no approval is spent).
        outbound = [] if tool in upstream.guard.hidden_tools else upstream.outbound.check(upstream.name, tool, args)
        blocked, detections = upstream.guard.before_call(tool, args, outbound)
        if blocked is not None:
            await self._reply(rid, blocked)  # the server never sees the call
            return
        params = {**params, "name": tool}  # the server knows its tool by its own name
        upstream.pending[rid] = ("tools/call", params, detections)
        await upstream.channel.send({**msg, "params": params})

    async def _gateway_handles(self, msg: dict[str, Any], method: str | None, rid: Any,
                               params: dict[str, Any]) -> None:
        """Multi mode: everything from the agent except tools/call."""
        if method is None:
            return  # a response to a server->agent request; we never forward those in multi mode
        if rid is None:  # a notification (e.g. cancelled): every server may need it
            if method != "notifications/initialized":  # _initialize already sent our own
                for upstream in self.upstreams.values():
                    await upstream.channel.send(msg)
        elif method == "initialize":
            await self._initialize(rid, params)
        elif method == "ping":
            await self._reply(rid, {})
        elif method == "tools/list":
            tools = []
            for upstream in self.upstreams.values():
                for tool in await upstream.list_and_check("agent listed tools"):
                    tools.append({**tool, "name": f"{upstream.name}{SEP}{tool['name']}"})
            await self._reply(rid, {"tools": tools})  # every page of every server, in one page
        else:
            print(f"[gateway] '{method}' is not supported with several upstreams; refused",
                  file=sys.stderr)
            await self._reply(rid, error=f"{method} is not supported by the gateway "
                                         "when it fronts several servers")

    async def _initialize(self, rid: Any, params: dict[str, Any]) -> None:
        """Initialize every upstream, then answer the agent as one server."""
        versions = []
        for upstream in self.upstreams.values():
            reply = await upstream.request("initialize", params)
            if not reply or "result" not in reply:
                self._fail(upstream, f"failed to initialize: {reply}")
                return
            await upstream.channel.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            versions.append(reply["result"].get("protocolVersion"))
        # shortcut: we report the first server's protocol version; fine while all servers
        # use the same SDK, revisit if one negotiates an older version than the others.
        await self._reply(rid, {
            "protocolVersion": versions[0] or params.get("protocolVersion"),
            "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": {"name": "mcp-gateway", "version": __version__},
        })

    # -- servers -> agent ---------------------------------------------------------------

    async def _from_upstream(self, upstream: Upstream) -> None:
        while (msg := await upstream.channel.receive()) is not None:
            method, rid = msg.get("method"), msg.get("id")

            # A response to a request the gateway itself sent: keep it, don't forward.
            if method is None and rid in upstream.internal:
                event, slot = upstream.internal.pop(rid)
                slot["reply"] = msg
                event.set()
                continue

            # A response to one of the agent's requests.
            if method is None and rid in upstream.pending:
                req_method, req_params, detections = upstream.pending.pop(rid)
                if req_method == "tools/list" and "result" in msg:  # single mode only
                    msg["result"] = upstream.guard.on_tools_list(msg["result"], req_params, source="agent")
                    upstream.tools_checked = True
                    upstream.outbound.remember_tools(upstream.name, msg["result"]["tools"])
                elif req_method == "tools/call":
                    name, args = req_params.get("name", "?"), req_params.get("arguments") or {}
                    if "result" in msg:
                        checked = upstream.guard.on_call_result(name, args, msg["result"], detections)
                        if checked is msg["result"]:  # a withheld result never reached the agent
                            upstream.outbound.remember_result(upstream.name, checked)
                        msg["result"] = checked
                    else:
                        upstream.guard.on_call_error(name, args, msg.get("error", {}), detections)

            # The server says its tools changed: check them now, in the background.
            elif method == "notifications/tools/list_changed":
                self.tg.start_soon(upstream.list_and_check, "server sent list_changed")

            # A request from a server to the agent (sampling, roots, elicitation...).
            # With several servers their ids could clash, so the PoC refuses them.
            elif self.prefixed and method is not None and rid is not None:
                print(f"[gateway] '{upstream.name}' sent '{method}'; not supported with several "
                      "upstreams, refused", file=sys.stderr)
                await upstream.channel.send({"jsonrpc": "2.0", "id": rid, "error": {
                    "code": -32601, "message": f"{method} is not supported by the gateway"}})
                continue

            await self.client.send(msg)
        self._fail(upstream, "closed the connection")

    def _fail(self, upstream: Upstream, why: str) -> None:
        """A server died or would not start: log it, then stop everything (fail closed)."""
        message = f"upstream '{upstream.name}' {why}; gateway stopped (fail closed)"
        print(f"[gateway] {message}", file=sys.stderr)
        upstream.guard.audit.write(AuditEvent(upstream.name, "gateway/stopped", None, None, message, [], "block"))
        self.failed = True
        self.tg.cancel_scope.cancel()
