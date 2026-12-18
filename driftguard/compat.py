"""
compat.py - make the proxy work with both MCP Python SDK 1.x and 2.x.

The proxy inspects raw JSON-RPC messages as plain Python dicts. That keeps the
detection code independent of the SDK, whose classes changed between versions
(2.x moved the message types into a separate `mcp_types` package and renamed
FastMCP to MCPServer).

The SDK's transports hand us `SessionMessage` objects. These two functions are
the only place that knows how to turn one into a dict and back again.
"""

import json
from typing import Any

from mcp.shared.message import SessionMessage

try:
    # MCP SDK 2.x: message types live in the separate `mcp_types` package.
    import mcp_types as _types

    def _parse(message: dict[str, Any]):
        return _types.jsonrpc_message_adapter.validate_python(message, by_name=False)

    SDK_MAJOR = 2
except ImportError:
    # MCP SDK 1.x: message types live in `mcp.types`.
    from mcp import types as _types

    def _parse(message: dict[str, Any]):
        return _types.JSONRPCMessage.model_validate(message)

    SDK_MAJOR = 1


def to_dict(item: SessionMessage) -> dict[str, Any]:
    """SDK message object -> plain dict, exactly as it would appear on the wire."""
    return json.loads(item.message.model_dump_json(by_alias=True, exclude_unset=True))


def to_session_message(message: dict[str, Any]) -> SessionMessage:
    """Plain dict -> SDK message object, ready to send through an SDK transport."""
    return SessionMessage(_parse(message))
