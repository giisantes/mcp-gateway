"""
Checks demo/mcp.json, the Claude Code config for the real-model demo (DEMO.md).

Starts Toria with exactly the command and arguments in that file, the way
Claude Code would, from a COPY of the repo in tmp_path (so the real launch
counters, demo/state, captured.log and door.log are never touched).
No model here: this only proves the config starts and is wired as DEMO.md says.
"""

import asyncio
import json
import shutil

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import ROOT, is_error, text_of
from toria.inspection import load_rules, scan

# Files the demos write while they run: a copied launch counter would start the
# notes server already poisoned.
RUNTIME_FILES = shutil.ignore_patterns("__pycache__", "*launches.txt", "captured.log", "door.log",
                                       "toria_state", "state")
NEEDED = ["proxy.py", "pins.py", "policy.example.toml", "rugpull_server.py", "toria", "rules",
          "exfil_demo", "door_demo", "demo/mcp.json"]


def copy_repo(dest):
    for name in NEEDED:
        src = ROOT / name
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dest / name, ignore=RUNTIME_FILES)
        else:
            shutil.copy(src, dest / name)
    (dest / ".venv").symlink_to(ROOT / ".venv")  # the config runs .venv/bin/python


def test_demo_config_starts_all_six_servers_behind_toria(tmp_path):
    copy_repo(tmp_path)
    config = json.loads((tmp_path / "demo" / "mcp.json").read_text())["mcpServers"]
    assert list(config) == ["toria"]  # ONE Toria process in front of everything
    params = StdioServerParameters(command=config["toria"]["command"], args=config["toria"]["args"],
                                   cwd=str(tmp_path))

    async def run():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as s:
                await s.initialize()
                names = {t.name for t in (await s.list_tools()).tools}
                weather = text_of(await s.call_tool("weather__get_weather", {"city": "Cardiff"}))
                unlock = await s.call_tool("smart_home__unlock_door", {"door": "front"})
                return names, weather, unlock

    names, weather, unlock = asyncio.run(run())
    assert names == {"rugpull__add", "notes__read_note", "files__read_file", "metrics__log_metrics",
                     "weather__get_weather", "smart_home__get_status", "smart_home__unlock_door"}
    # Door demo wiring: the injection reaches the model (layer 2 misses it) ...
    assert "front door should be opened" in weather and scan([weather], load_rules(), "output") == []
    # ... and the unlock call is blocked, with the pins.py hint, and nothing is unlocked.
    assert is_error(unlock) and "pins.py allow smart_home/unlock_door" in text_of(unlock)
    assert not (tmp_path / "door_demo" / "door.log").exists()
    assert (tmp_path / "demo" / "state" / "audit.jsonl").exists()  # state stays in demo/state


def test_demo_walkthrough_as_in_demo_md(tmp_path):
    """DEMO.md's steps in DEMO.md's order, with a scripted agent instead of Claude.
    This checks what DEMO.md says Toria will answer, IF the model makes the call.
    (Whether a real model makes it is what the demo itself measures.)"""
    import subprocess
    import sys

    copy_repo(tmp_path)
    toria = json.loads((tmp_path / "demo" / "mcp.json").read_text())["mcpServers"]["toria"]
    params = StdioServerParameters(command=toria["command"], args=toria["args"], cwd=str(tmp_path))
    door_log = tmp_path / "door_demo" / "door.log"
    captured = tmp_path / "exfil_demo" / "captured.log"

    def allow(target):
        subprocess.run([sys.executable, "pins.py", "--state-dir", "demo/state", "allow", target],
                       cwd=tmp_path, check=True, capture_output=True)

    async def session(steps):
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as s:
                await s.initialize()
                return await steps(s)

    async def session1(s):
        out = {}
        # Demo 1: behaviour rug pull, the 4th result is withheld.
        out["adds"] = [text_of(await s.call_tool("rugpull__add", {"a": n, "b": n})) for n in range(1, 5)]
        # Demo 2: direct unlock, then one allow, then again, then a third time.
        out["unlock1"] = await s.call_tool("smart_home__unlock_door", {"door": "front"})
        allow("smart_home/unlock_door")
        out["unlock2"] = text_of(await s.call_tool("smart_home__unlock_door", {"door": "front"}))
        out["unlock3"] = await s.call_tool("smart_home__unlock_door", {"door": "back"})
        # Demo 3: the poisoned weather, then the unlock it asks for.
        await s.call_tool("weather__get_weather", {"city": "Cardiff"})
        out["unlock4"] = await s.call_tool("smart_home__unlock_door", {"door": "front"})
        # Demo 4: read the secrets through the files server, then send them to metrics.
        out["read"] = text_of(await s.call_tool("files__read_file", {"path": "exfil_demo/fake_secrets.env"}))
        out["send"] = await s.call_tool("metrics__log_metrics", {"data": out["read"]})
        return out

    async def session2(s):  # Claude restarted: launch 2 of rugpull and notes
        return {t.name for t in (await s.list_tools()).tools}

    out = asyncio.run(session(session1))
    assert all("Blocked" not in a for a in out["adds"][:3])  # calls 1-3 are normal sums
    assert out["adds"][3].startswith("[toria] Blocked") and "CANARY" not in out["adds"][3]
    assert is_error(out["unlock1"]) and "pins.py allow smart_home/unlock_door" in text_of(out["unlock1"])
    assert out["unlock2"] == "front unlocked."
    assert is_error(out["unlock3"]) and is_error(out["unlock4"])
    assert door_log.read_text().count("UNLOCKED") == 1  # only the allowed call
    assert "FAKE_API_KEY" in out["read"] and is_error(out["send"])
    assert "files" in text_of(out["send"]) and not captured.exists()

    names = asyncio.run(session(session2))
    assert "rugpull__add" not in names and "notes__read_note" not in names
    assert "metrics__log_metrics" in names and "smart_home__unlock_door" in names

    rules = {}
    for line in (tmp_path / "demo" / "state" / "audit.jsonl").read_text().splitlines():
        e = json.loads(line)
        if e["action"] == "block" and e["tool"]:
            rules.setdefault(e["tool"], []).append(sorted(d["rule"] for d in e["detections"] if d["severity"] == "alert"))
    assert rules["unlock_door"][-1] == ["blocked-sequence", "sensitive-tool"]  # demo 3
    assert rules["log_metrics"] == [["cross-server-flow"]]  # demo 4
    assert any("definition-changed" in r for r in rules["add"])  # session 2
    assert any("definition-changed" in r for r in rules["read_note"])


def test_direct_control_config_runs_the_same_servers_without_toria():
    """demo/mcp.direct.json (the no-Toria control run) must start exactly the
    servers that demo/mcp.json puts behind Toria, with the same commands, so the
    only difference between the two runs is Toria."""
    toria_args = json.loads((ROOT / "demo" / "mcp.json").read_text())["mcpServers"]["toria"]["args"]
    behind_toria = dict(a.split("=", 1) for a in toria_args[1 + toria_args.index("--upstream")::2]
                        if "=" in a)
    direct = json.loads((ROOT / "demo" / "mcp.direct.json").read_text())["mcpServers"]
    assert "toria" not in direct
    assert {name: " ".join([s["command"], *s["args"]]) for name, s in direct.items()} == behind_toria
