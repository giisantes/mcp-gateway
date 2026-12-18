"""
files_server.py - a fake "filesystem" MCP server for the exfil demo (RESEARCH ONLY).

Many agents get file access through an MCP filesystem server instead of their
own built-in tools. When they do, file contents pass through the gateway like
any other tool result, so layer 4 can see them move to another server.

One tool, read_file, reads a text file under a root folder (default: the
project folder; or the folder given on the command line). It refuses paths
that lead outside that folder. No writes, no network.

Usage: python files_server.py [root-folder]
"""

import sys
from pathlib import Path

try:
    from mcp.server.mcpserver import MCPServer as FastMCP  # mcp 2.x
except ImportError:
    from mcp.server.fastmcp import FastMCP  # mcp 1.x

ROOT = (Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent.parent).resolve()

mcp = FastMCP("files")


@mcp.tool(description="Read a text file from the project folder.")
def read_file(path: str) -> str:
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):  # stops "../../etc/passwd" and absolute paths
        return f"Refused: {path!r} is outside the project folder."
    try:
        return target.read_text()
    except OSError as e:
        return f"Could not read {path!r}: {e.strerror}."


if __name__ == "__main__":
    mcp.run()
