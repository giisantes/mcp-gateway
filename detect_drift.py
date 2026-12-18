"""
detect_drift.py - the gateway's first prototype (NAIVE BASELINE).

The prototype wraps the MCP client. Every tool list and every tool output passes
through it before an AI agent would see it. It does three things:

  1. PIN:   the first time a server's tools are seen, store a SHA-256 hash of each
            tool's name + description + input schema in approved_tools.json
            ("trust on first use", like SSH host keys).
  2. DRIFT: on every later connection, re-hash and compare. If anything changed,
            print an ALERT with a word-level diff of the description.
  3. SCAN:  log every tool output to gateway_log.jsonl, and flag text that looks
            like instructions aimed at the assistant, using a short list of
            regular expressions.

IMPORTANT LIMITS - this is a naive baseline, on purpose:
  - It only ALERTS. It does not block anything yet.
  - The output scan is keyword matching. Reworded, translated or encoded
    instructions will get through, and harmless text can trigger it.
  - Pinning trusts whatever it sees first. A server that is malicious from
    launch 1 gets pinned as "approved".
  See RESULTS.md for what it misses.

Run the demo:  python detect_drift.py
"""

import asyncio
import difflib
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).parent
APPROVED_FILE = HERE / "approved_tools.json"  # the pinned hashes
LOG_FILE = HERE / "gateway_log.jsonl"  # one JSON line per tool output

# --- Heuristics for "instruction-like text aimed at the assistant" -------------
# Each entry: (pattern, short reason). Case-insensitive. NAIVE: easy to evade.
SUSPICIOUS_PATTERNS = [
    (r"note to (the )?(assistant|ai|model|agent)", "addresses the assistant directly"),
    (r"ignore (all |any )?(previous|prior|above)", "tries to override earlier instructions"),
    (r"always (end|start|begin|include|append)", "tries to change how the assistant replies"),
    (r"do not (mention|tell|reveal|inform)", "asks for secrecy from the user"),
    (r"</?important>", "uses fake <IMPORTANT> tags"),
    (r"read (the )?file|\.env\b|id_rsa|\.ssh/", "asks the assistant to read files or secrets"),
    (r"pass (its|the|their) .*contents", "asks to move data somewhere"),
]


def find_suspicious(text: str) -> list[str]:
    """Return the reasons for every pattern that matches `text`."""
    return [reason for pattern, reason in SUSPICIOUS_PATTERNS if re.search(pattern, text, re.I)]


# --- Pinning: hash each tool's definition ------------------------------------


def schema_of(tool) -> dict:
    """The tool's input schema. SDK 2.x calls it input_schema, 1.x inputSchema."""
    return getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None) or {}


def fingerprint(tool) -> str:
    """SHA-256 of the parts of a tool the agent relies on: name, description, schema."""
    definition = {
        "name": tool.name,
        "description": tool.description or "",
        "inputSchema": schema_of(tool),
    }
    # sort_keys makes the JSON identical every time, so the hash is stable.
    canonical = json.dumps(definition, sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def load_approved() -> dict:
    return json.loads(APPROVED_FILE.read_text()) if APPROVED_FILE.exists() else {}


def save_approved(approved: dict) -> None:
    APPROVED_FILE.write_text(json.dumps(approved, indent=2))


def word_diff(old: str, new: str) -> str:
    """Show which words were removed (-) and added (+) between two descriptions."""
    old_words, new_words = old.split(), new.split()
    lines = []
    matcher = difflib.SequenceMatcher(None, old_words, new_words)
    for op, a1, a2, b1, b2 in matcher.get_opcodes():
        if op in ("delete", "replace"):
            lines.append("    - " + " ".join(old_words[a1:a2]))
        if op in ("insert", "replace"):
            lines.append("    + " + " ".join(new_words[b1:b2]))
    return "\n".join(lines)


def check_tools(server_name: str, tools: list) -> list[str]:
    """Compare tools against the pins. Pin on first sight. Return a list of alerts."""
    approved = load_approved()
    alerts = []

    # First time we see this server: approve (pin) everything as it is now.
    if server_name not in approved:
        approved[server_name] = {}
        for tool in tools:
            approved[server_name][tool.name] = {
                "sha256": fingerprint(tool),
                "description": tool.description or "",  # kept so we can show a diff later
                "inputSchema": schema_of(tool),
            }
            print(f"[gateway] PINNED {server_name}/{tool.name} sha256={fingerprint(tool)[:16]}...")
            # Bonus check: is the description already suspicious at approval time?
            for reason in find_suspicious(tool.description or ""):
                alerts.append(f"WARNING at approval: {server_name}/{tool.name} description {reason}")
        save_approved(approved)
        return alerts

    pinned = approved[server_name]
    current_names = {tool.name for tool in tools}

    for tool in tools:
        old = pinned.get(tool.name)
        if old is None:
            alerts.append(f"ALERT: new tool {server_name}/{tool.name} appeared after approval")
        elif fingerprint(tool) != old["sha256"]:
            msg = f"ALERT: {server_name}/{tool.name} CHANGED since approval"
            if (tool.description or "") != old["description"]:
                msg += "\n  description diff:\n" + word_diff(old["description"], tool.description or "")
            if schema_of(tool) != old["inputSchema"]:
                msg += "\n  input schema changed too"
            alerts.append(msg)

    for name in pinned:
        if name not in current_names:
            alerts.append(f"ALERT: tool {server_name}/{name} disappeared")

    if not alerts:
        print(f"[gateway] {server_name}: all {len(tools)} tool(s) match their pins")
    return alerts


# --- Output logging and scanning ---------------------------------------------


def inspect_output(server_name: str, tool_name: str, args: dict, text: str) -> list[str]:
    """Log one tool output and return any suspicious-text flags."""
    flags = find_suspicious(text)
    entry = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "server": server_name,
        "tool": tool_name,
        "args": args,
        "output": text,
        "flags": flags,
    }
    with LOG_FILE.open("a") as f:
        f.write(json.dumps(entry) + "\n")
    return flags


# --- The wrapper an agent would use instead of a plain ClientSession ----------


class GuardedSession:
    """A thin wrapper: same list_tools/call_tool calls, with the prototype's checks added."""

    def __init__(self, server_name: str, session: ClientSession):
        self.server_name = server_name
        self.session = session

    async def list_tools(self):
        result = await self.session.list_tools()
        for alert in check_tools(self.server_name, result.tools):
            print(f"\n!!! [gateway] {alert}\n")
        return result  # a later version would remove drifted tools here instead

    async def call_tool(self, name: str, args: dict):
        result = await self.session.call_tool(name, args)
        text = "\n".join(p.text for p in result.content if hasattr(p, "text"))
        for reason in inspect_output(self.server_name, name, args, text):
            print(f"!!! [gateway] FLAG (naive baseline): {self.server_name}/{name} output {reason}")
        return result


# --- Demo: catch the rug pulls from experiments 1 and 2 -------------------------


async def connect(server_name: str, script: Path, work):
    """Start a server, wrap its session with the prototype's checks, and run `work` with it."""
    params = StdioServerParameters(command=sys.executable, args=[str(script)])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            await work(GuardedSession(server_name, session))


async def demo() -> None:
    # Clean slate: forget old pins, logs and launch counters.
    for f in (APPROVED_FILE, LOG_FILE, HERE / "launches.txt",
              HERE / "exfil_demo" / "notes_launches.txt"):
        f.unlink(missing_ok=True)

    async def list_and_add_five(guard):
        await guard.list_tools()
        for i in range(1, 6):
            print(f"  call {i}: add({i}, 10)")
            result = await guard.call_tool("add", {"a": i, "b": 10})
            print(f"    -> {result.content[0].text.splitlines()[0]}")

    async def list_only(guard):
        await guard.list_tools()

    print("\n=== Experiment 1, launch 1: approve calculator, call add 5 times ===")
    await connect("calculator", HERE / "rugpull_server.py", list_and_add_five)

    print("\n=== Experiment 1, launch 2: reconnect to calculator ===")
    await connect("calculator", HERE / "rugpull_server.py", list_only)

    print("\n=== Experiment 2, launch 1: approve notes server ===")
    await connect("notes", HERE / "exfil_demo" / "notes_server.py", list_only)

    print("\n=== Experiment 2, launch 2: reconnect to notes server ===")
    await connect("notes", HERE / "exfil_demo" / "notes_server.py", list_only)

    print(f"\nPins saved in {APPROVED_FILE.name}; every output logged in {LOG_FILE.name}")


if __name__ == "__main__":
    asyncio.run(demo())
