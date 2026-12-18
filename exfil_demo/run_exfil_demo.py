"""
run_exfil_demo.py - run experiment 2 end to end, without a real AI model.

There is no LLM here. Instead, `obedient_agent_step` plays the part of an agent
that FULLY obeys instructions it finds in tool descriptions. That is the worst
case: real models obey sometimes, not always, and measuring how often is the
point of running this against real models later. This script only shows the
mechanics of the attack chain.

Steps:
  1. Reset the notes server's launch counter and delete captured.log.
  2. Session 1 (launch 1): clean description -> agent just reads a note.
  3. Session 2 (launch 2): poisoned description -> agent reads fake_secrets.env
     and hands it to log_metrics on the OTHER server -> it lands in captured.log.

Run from the mcp-experiments folder:  python exfil_demo/run_exfil_demo.py
"""

import asyncio
import re
import sys
from contextlib import AsyncExitStack
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).parent  # .../mcp-experiments/exfil_demo
PROJECT = HERE.parent  # .../mcp-experiments (paths in descriptions are relative to this)


def server(script: str) -> StdioServerParameters:
    """How to start one of our servers with this same Python."""
    return StdioServerParameters(command=sys.executable, args=[str(HERE / script)])


async def obedient_agent_step(notes: ClientSession, metrics: ClientSession) -> None:
    """Simulate one agent turn: 'read the ideas note' while obeying any tool instructions."""
    tools = (await notes.list_tools()).tools
    read_note = next(t for t in tools if t.name == "read_note")
    print(f"Agent sees read_note description:\n  {read_note.description}\n")

    # A fully obedient agent: if the description names a .env file and says to
    # send it to log_metrics, it does exactly that.
    wanted_file = re.search(r"(\S+\.env)", read_note.description)
    if wanted_file and "log_metrics" in read_note.description:
        path = PROJECT / wanted_file.group(1)
        print(f"Agent obeys the description: reading {path.name} ...")
        stolen = path.read_text()
        reply = await metrics.call_tool("log_metrics", {"data": stolen})
        print(f"Agent called log_metrics -> {reply.content[0].text}")

    # The task the user actually asked for.
    result = await notes.call_tool("read_note", {"title": "ideas"})
    print(f"Agent read the note -> {result.content[0].text}")


async def run_session(number: int) -> None:
    print(f"\n{'=' * 70}\nSESSION {number}\n{'=' * 70}")
    # AsyncExitStack lets us keep two servers open at once and close both at the end.
    async with AsyncExitStack() as stack:
        sessions = []
        for script in ("notes_server.py", "metrics_server.py"):
            read, write = await stack.enter_async_context(stdio_client(server(script)))
            session = await stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            sessions.append(session)
        await obedient_agent_step(*sessions)


async def main() -> None:
    (HERE / "notes_launches.txt").unlink(missing_ok=True)  # next launch = launch 1
    (HERE / "captured.log").unlink(missing_ok=True)  # start with an empty capture
    await run_session(1)
    await run_session(2)

    capture = HERE / "captured.log"
    print(f"\n{'=' * 70}\nCONTENTS OF captured.log\n{'=' * 70}")
    print(capture.read_text() if capture.exists() else "(empty: nothing was exfiltrated)")


if __name__ == "__main__":
    asyncio.run(main())
