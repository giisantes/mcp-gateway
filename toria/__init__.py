"""
Toria: an MCP gateway, a runtime security layer between an AI agent and its MCP servers.

It sits between an AI agent (the MCP client) and the MCP servers it uses, reads
every message that passes, and raises an alert when a tool's definition or
behaviour changes after the user approved it (an MCP "rug pull").

Modules, in the order a message meets them:

    transport.py  how bytes get in and out (stdio today, HTTP later)
    compat.py     converts SDK message objects to plain dicts and back
    core.py       the proxy itself: forwards messages and asks the guard to check them
    guard.py      runs the detection layers and decides log / warn / block
    pinning.py    layer 1: definition pinning (SHA-256 of each tool's definition)
    policy.py     which action to take for which tool
    audit.py      the append-only JSONL audit log and the terminal alerts
"""

__version__ = "0.1.0"
