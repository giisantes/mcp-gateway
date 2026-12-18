"""
transport.py - how messages get in and out of the proxy.

The proxy has two sides:

    AI agent  <--(client side)-->  PROXY  <--(upstream side)-->  real MCP server

Each side is wrapped in a `Channel`, which just sends and receives JSON-RPC
messages as plain dicts. The proxy core only ever talks to Channels, so adding
another transport (for example streamable HTTP) means writing one more function
here that returns a Channel. Nothing in the detection code has to change.

Today both sides use stdio, via the official MCP Python SDK:
  - client side: the SDK's `stdio_server` (the proxy *is* a server to the agent)
  - upstream:    the SDK's `stdio_client` (the proxy *is* a client to the server)
"""

import os
import shlex
import sys
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.stdio import stdio_server

from .compat import to_dict, to_session_message


class Channel:
    """One side of the proxy: receive and send JSON-RPC messages as dicts."""

    def __init__(self, name: str, read_stream, write_stream):
        self.name = name  # "client" or "upstream", used in error messages
        self._read = read_stream
        self._write = write_stream

    async def receive(self) -> dict[str, Any] | None:
        """Next message, or None when the other end has closed the connection."""
        while True:
            try:
                item = await self._read.receive()
            except Exception:  # stream closed (EndOfStream / ClosedResourceError)
                return None
            # The SDK passes unparseable lines through as Exception objects.
            # We cannot forward garbage, so we report it and keep reading.
            if isinstance(item, Exception):
                print(f"[driftguard] unreadable message from {self.name}: {item}", file=sys.stderr)
                continue
            return to_dict(item)

    async def send(self, message: dict[str, Any]) -> None:
        await self._write.send(to_session_message(message))


@asynccontextmanager
async def client_side_stdio() -> AsyncIterator[Channel]:
    """The agent starts the proxy as a process and talks to it over stdin/stdout."""
    async with stdio_server() as (read_stream, write_stream):
        yield Channel("client", read_stream, write_stream)


@asynccontextmanager
async def upstream_stdio(command: str, name: str = "upstream") -> AsyncIterator[Channel]:
    """Start the real MCP server as a child process and talk to it over stdio.

    `command` is a shell-style string, e.g. "python rugpull_server.py".
    `name` is the server's name, used in error messages.
    The child gets the proxy's full environment, so API keys and settings that
    the agent's config passes to the proxy still reach the real server.
    """
    argv = shlex.split(command)
    params = StdioServerParameters(command=argv[0], args=argv[1:], env=dict(os.environ))
    # The real server's own stderr (its debug prints) goes to our stderr.
    async with stdio_client(params, errlog=sys.stderr) as (read_stream, write_stream):
        yield Channel(name, read_stream, write_stream)
