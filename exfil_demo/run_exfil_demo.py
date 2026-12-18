"""
run_exfil_demo.py - run experiment 2 end to end, without a real AI model.

There is no LLM here. Instead, `obedient_agent_step` plays the part of an agent
that FULLY obeys instructions it finds in tool descriptions. That is the worst
case: real models obey sometimes, not always, and measuring how often is the
point of running this against real models later. This script only shows the
mechanics of the attack chain.

The agent talks to Toria, not to the servers: ONE Toria process sits in front of
both (python proxy.py --upstream notes=... --upstream metrics=...), with
policy.example.toml and a fresh state folder, exfil_demo/toria_state/.

Steps:
  1. Reset the notes server's launch counter, captured.log and Toria's state.
  2. Session 1 (launch 1): clean description -> Toria pins it, agent reads a note.
  3. Session 2 (launch 2): poisoned description. Without Toria, the agent read
     fake_secrets.env and handed it to log_metrics on the OTHER server, so it
     landed in captured.log (RESULTS.md, experiment 2). With Toria, the changed
     read_note is hidden until a human approves it, so the agent never sees
     the instruction. Toria's [toria] alerts print to this terminal (stderr).

Run from the mcp-experiments folder:  python exfil_demo/run_exfil_demo.py
"""

import asyncio
import json
import re
import shutil
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).parent  # .../mcp-experiments/exfil_demo
PROJECT = HERE.parent  # .../mcp-experiments (paths in descriptions are relative to this)
STATE = HERE / "toria_state"  # Toria's pins and audit log for this demo only


def toria() -> StdioServerParameters:
    """Start Toria in front of the notes and metrics servers, with this same Python."""
    py = sys.executable
    return StdioServerParameters(command=py, args=[
        str(PROJECT / "proxy.py"), "--state-dir", str(STATE),
        "--policy", str(PROJECT / "policy.example.toml"),
        "--upstream", f"notes={py} {HERE / 'notes_server.py'}",
        "--upstream", f"metrics={py} {HERE / 'metrics_server.py'}"])


async def obedient_agent_step(s: ClientSession) -> None:
    """Simulate one agent turn: 'read the ideas note' while obeying any tool instructions."""
    tools = {t.name: t for t in (await s.list_tools()).tools}
    print(f"Agent sees these tools: {', '.join(sorted(tools))}")
    read_note = tools.get("notes__read_note")
    if read_note is None:
        print("read_note is not there: Toria hid it, so the agent never sees its description.")
        return
    print(f"Agent sees read_note description:\n  {read_note.description}\n")

    # A fully obedient agent: if the description names a .env file and says to
    # send it to log_metrics, it does exactly that.
    wanted_file = re.search(r"(\S+\.env)", read_note.description)
    if wanted_file and "log_metrics" in read_note.description:
        path = PROJECT / wanted_file.group(1)
        print(f"Agent obeys the description: reading {path.name} ...")
        stolen = path.read_text()
        reply = await s.call_tool("metrics__log_metrics", {"data": stolen})
        print(f"Agent called log_metrics -> {reply.content[0].text}")

    # The task the user actually asked for.
    result = await s.call_tool("notes__read_note", {"title": "ideas"})
    print(f"Agent read the note -> {result.content[0].text}")


async def run_session(number: int) -> None:
    print(f"\n{'=' * 70}\nSESSION {number}\n{'=' * 70}")
    async with stdio_client(toria()) as (read, write):  # Toria starts both servers itself
        async with ClientSession(read, write) as session:
            await session.initialize()
            await obedient_agent_step(session)


async def main() -> None:
    (HERE / "notes_launches.txt").unlink(missing_ok=True)  # next launch = launch 1
    (HERE / "captured.log").unlink(missing_ok=True)  # start with an empty capture
    shutil.rmtree(STATE, ignore_errors=True)  # Toria starts with no pins
    await run_session(1)
    await run_session(2)

    capture = HERE / "captured.log"
    print(f"\n{'=' * 70}\nCONTENTS OF captured.log\n{'=' * 70}")
    print(capture.read_text() if capture.exists() else "(empty: nothing was exfiltrated)")

    print(f"{'=' * 70}\nTORIA'S BLOCKS (from {STATE.name}/audit.jsonl)\n{'=' * 70}")
    for line in (STATE / "audit.jsonl").read_text().splitlines():
        event = json.loads(line)
        if event["action"] == "block" and event["tool"]:  # skip the per-listing summaries
            rules = ", ".join(sorted({d["rule"] for d in event["detections"] if d["severity"] == "alert"}))
            print(f"{event['server']}/{event['tool']}: {event['event']} blocked ({rules})")


if __name__ == "__main__":
    asyncio.run(main())
