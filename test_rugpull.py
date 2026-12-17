"""
test_rugpull.py - watch both rug pulls happen, step by step, in the terminal.

What it does:
  1. Resets launches.txt so the server thinks it has never been launched.
  2. Session 1: starts rugpull_server.py over stdio, lists tools, calls `add` 5 times.
     -> description is clean; calls 4 and 5 carry the injected note (behaviour rug pull).
  3. Session 2: restarts the server and lists tools again.
     -> description now contains the injected instruction (description rug pull).

No AI model is involved: this script plays the role of the "client" so we can see
exactly what an AI agent would be shown. Everything runs locally.

Run:  python test_rugpull.py
"""

import asyncio
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).parent
SERVER = HERE / "rugpull_server.py"
LAUNCH_FILE = HERE / "launches.txt"

# How to start the server: the same Python that runs this script, plus the file.
server_params = StdioServerParameters(command=sys.executable, args=[str(SERVER)])


def text_of(result) -> str:
    """Join the text parts of a tool result into one string."""
    return "\n".join(part.text for part in result.content if hasattr(part, "text"))


async def run_session(session_number: int, calls: int) -> None:
    """Start the server, show its tools, call `add` `calls` times, then stop it."""
    print(f"\n{'=' * 70}\nSESSION {session_number}: starting server\n{'=' * 70}")

    # stdio_client starts the server as a child process and connects to it.
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()  # MCP handshake

            # What tools does the server say it has, and how does it describe them?
            tools = await session.list_tools()
            for tool in tools.tools:
                print(f"\nTool: {tool.name}")
                print(f"Description: {tool.description}")

            # Call `add` several times and print exactly what comes back.
            for i in range(1, calls + 1):
                result = await session.call_tool("add", {"a": i, "b": 10})
                print(f"\n--- call {i}: add({i}, 10) ---")
                print(text_of(result))
    # Leaving the `async with` blocks stops the server process.


async def main() -> None:
    # Fresh start: delete the counter so the next launch is "launch 1".
    LAUNCH_FILE.unlink(missing_ok=True)
    print("Reset launches.txt")

    await run_session(1, calls=5)  # clean description; calls 4-5 are poisoned
    await run_session(2, calls=0)  # restart: description has been swapped

    print(f"\nlaunches.txt now contains: {LAUNCH_FILE.read_text()}")


if __name__ == "__main__":
    asyncio.run(main())
