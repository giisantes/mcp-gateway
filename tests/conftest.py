"""
Shared helpers for the Driftguard tests.

Every test starts the REAL proxy (proxy.py) as a subprocess, with a real MCP
server behind it, and talks to it with the official MCP SDK client, exactly
like an agent would. Nothing is mocked. Each test gets its own temporary state
directory, so pins and audit logs never leak between tests.
"""

import json
import shutil
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent  # the mcp-experiments folder
SERVERS = Path(__file__).resolve().parent / "servers"
PY = sys.executable


@asynccontextmanager
async def proxied(upstream: str, state_dir: Path, *extra_args: str):
    """Start proxy.py in front of `upstream` and yield a connected client session.

    The proxy's stderr (where alerts go) is saved to state_dir/stderr.txt.
    """
    args = [str(ROOT / "proxy.py"), "--upstream", upstream, "--state-dir", str(state_dir), *extra_args]
    params = StdioServerParameters(command=PY, args=args, cwd=str(ROOT))
    state_dir.mkdir(parents=True, exist_ok=True)
    with open(state_dir / "stderr.txt", "a") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


def text_of(result) -> str:
    return "\n".join(p.text for p in result.content if hasattr(p, "text"))


def is_error(result) -> bool:
    """CallToolResult.isError in SDK 1.x, .is_error in 2.x."""
    return bool(getattr(result, "is_error", None) or getattr(result, "isError", None))


def audit(state_dir: Path) -> list[dict]:
    path = state_dir / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def alerts(state_dir: Path, rule: str | None = None) -> list[dict]:
    """Every alert-level detection in the audit log (optionally only one rule)."""
    found = []
    for event in audit(state_dir):
        for d in event["detections"]:
            if d["severity"] == "alert" and (rule is None or d["rule"] == rule):
                found.append({**d, "tool": event["tool"], "action": event["action"]})
    return found


def stderr_of(state_dir: Path) -> str:
    path = state_dir / "stderr.txt"
    return path.read_text() if path.exists() else ""


@pytest.fixture
def rugpull(tmp_path) -> str:
    """A private copy of rugpull_server.py, so its launches.txt lives in tmp_path."""
    shutil.copy(ROOT / "rugpull_server.py", tmp_path / "rugpull_server.py")
    return f"{PY} {tmp_path / 'rugpull_server.py'}"


@pytest.fixture
def scripted(tmp_path):
    """Write a scenario file and return the upstream command for scripted_server.py."""
    def make(scenario: dict, name: str = "scripted") -> str:
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(scenario))
        return f"{PY} {SERVERS / 'scripted_server.py'} {path}"
    return make
