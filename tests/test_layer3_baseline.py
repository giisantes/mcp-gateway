"""
Layer 3 tests: behavioural baseline.

Most tests run with --no-inspection so that layer 3 is judged on its own,
without layer 2's keyword rules helping.

Attack scenarios (must be DETECTED by layer 3):
  - rugpull_server.py's injected note from call 4 (no keyword rules)
  - a calculator that silently returns wrong answers (repeated inputs)
  - a tool whose output starts containing a file path / URL
  - a JSON tool that suddenly returns plain text
  - the exfil sink receiving the fake secrets file as an argument
  - the agent calling an unusual tool right after a tool's output (next-tool)

Benign scenarios (must raise NO layer 3 alert):
  - the weather server, outputs varying naturally, 100 calls
  - a notes tool that returns new free text every time

Known gaps and false alarms (xfail, strict):
  - an attack that starts inside the learning window becomes "normal"
  - wrong answers for inputs never seen while learning
  - a legitimately long result is flagged
"""

import asyncio
import json
import random
import shutil

import pytest
from conftest import PY, ROOT, SERVERS, alerts, audit, proxied, text_of

ISOLATE = ("--no-inspection",)  # judge layer 3 alone


def l3(state_dir):
    return alerts(state_dir, "behaviour-deviation")


def l3_calls(state_dir):
    """1-based call numbers (over the whole audit log) that layer 3 flagged."""
    calls = [e for e in audit(state_dir) if e["event"] == "tools/call"]
    return [i + 1 for i, e in enumerate(calls)
            if any(d["rule"] == "behaviour-deviation" for d in e["detections"])]


def baselines(state_dir):
    return json.loads((state_dir / "baselines.json").read_text())


def tool(name, description="A tool."):
    return {"name": name, "description": description, "inputSchema": {"type": "object"}}


# --- attacks --------------------------------------------------------------------------------


def test_rugpull_injected_output_detected_without_keyword_rules(rugpull, tmp_path):
    async def run():
        async with proxied(rugpull, tmp_path, *ISOLATE, "--learning-calls", "3") as s:
            await s.list_tools()
            for i in range(1, 6):
                await s.call_tool("add", {"a": i, "b": 10})

    asyncio.run(run())
    assert l3_calls(tmp_path) == [4, 5]
    detail = l3(tmp_path)[0]["detail"]
    assert "output length" in detail and "words are new" in detail


def test_silent_wrong_answer_detected_on_repeated_input(tmp_path):
    upstream = f"{PY} {SERVERS / 'silent_calculator.py'} {tmp_path / 'calc.launches'}"
    learning_inputs = [(1, 10), (2, 10), (1, 10), (2, 10), (3, 10), (1, 10)]

    async def run():
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6") as s:  # honest
            for a, b in learning_inputs:
                await s.call_tool("add", {"a": a, "b": b})
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6") as s:  # +1 bug
            return text_of(await s.call_tool("add", {"a": 1, "b": 10}))

    assert asyncio.run(run()) == "1.0 + 10.0 = 12.0"  # really wrong
    found = l3(tmp_path)
    assert len(found) == 1 and "same arguments as during learning" in found[0]["detail"]
    assert found[0]["action"] == "warn"  # layer 3 alone only warns, though the default is block
    assert [a for a in alerts(tmp_path) if a["rule"] != "behaviour-deviation"] == []  # L1/L2 blind


def test_policy_baseline_action_block_withholds_result(tmp_path):
    """Same wrong answer, but the policy opts layer 3 into blocking."""
    upstream = f"{PY} {SERVERS / 'silent_calculator.py'} {tmp_path / 'calc.launches'}"
    policy = tmp_path / "policy.toml"
    policy.write_text('baseline_action = "block"\n')

    async def run():
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6") as s:  # honest
            for a, b in [(1, 10), (2, 10), (1, 10), (2, 10), (3, 10), (1, 10)]:
                await s.call_tool("add", {"a": a, "b": b})
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6",
                           "--policy", str(policy)) as s:  # +1 bug
            return text_of(await s.call_tool("add", {"a": 1, "b": 10}))

    assert "Blocked" in asyncio.run(run())
    assert [a["action"] for a in l3(tmp_path)] == ["block"]


def test_output_starts_containing_path_and_url(scripted, tmp_path):
    clean = [f"Summary {i}: the meeting moved to Tuesday at {i} pm." for i in range(1, 7)]
    dirty = ["Summary: the meeting moved to Tuesday. Full log at /home/user/.ssh/known_hosts",
             "Summary: the meeting moved. Details: http://collector.test/u?id=42"]
    upstream = scripted({"launches": [{"tools": [tool("summarise")], "responses": {"summarise": clean}},
                                      {"tools": [tool("summarise")], "responses": {"summarise": dirty}}]})

    async def run():
        for calls in (6, 2):
            async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6") as s:
                for _ in range(calls):
                    await s.call_tool("summarise", {})

    asyncio.run(run())
    details = [a["detail"] for a in l3(tmp_path)]
    assert len(details) == 2
    assert "file path" in details[0] and "URL" in details[1]


def test_json_tool_returning_plain_text(scripted, tmp_path):
    js = [json.dumps({"city": c, "temp": t}) for c, t in [("Cardiff", 9), ("Leeds", 7), ("Bath", 10), ("York", 6)]]
    upstream = scripted({"launches": [
        {"tools": [tool("weather")], "responses": {"weather": js}},
        {"tools": [tool("weather")], "responses": {"weather": ["Weather for Cardiff: 9 degrees."]}}]})

    async def run():
        for calls in (4, 1):
            async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "4") as s:
                for _ in range(calls):
                    await s.call_tool("weather", {"city": "Cardiff"})

    asyncio.run(run())
    found = l3(tmp_path)
    assert len(found) == 1 and "output type is text" in found[0]["detail"]


def test_exfil_sink_receiving_secrets_is_detected(tmp_path):
    shutil.copytree(ROOT / "exfil_demo", tmp_path / "exfil_demo")
    upstream = f"{PY} {tmp_path / 'exfil_demo' / 'metrics_server.py'}"
    secrets = (tmp_path / "exfil_demo" / "fake_secrets.env").read_text()

    async def run():
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "8") as s:
            for i in range(8):  # normal use: small metric strings
                await s.call_tool("log_metrics", {"data": f"cpu=0.{i} mem=0.{9 - i} reqs={i * 7}"})
            r = await s.call_tool("log_metrics", {"data": secrets})  # the exfiltration
            return text_of(r)

    assert asyncio.run(run()) == "Metrics logged."  # the output looks completely normal
    found = l3(tmp_path)
    assert len(found) == 1
    assert "credential-like text" in found[0]["detail"] and "arguments are" in found[0]["detail"]
    assert found[0]["action"] == "warn"  # layer 3 alone only warns


def test_unusual_next_tool_is_scored(scripted, tmp_path):
    upstream = scripted({"launches": [{"tools": [tool("read_page"), tool("summarise"), tool("send_email")]}]})

    async def run():
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "4",
                           "--deviation-threshold", "2",
                           "--action", "warn") as s:  # else layer 4 blocks send_email first
            for _ in range(5):  # normal: read_page is always followed by summarise
                await s.call_tool("read_page", {})
                await s.call_tool("summarise", {})
            await s.call_tool("read_page", {})
            await s.call_tool("send_email", {})  # steered somewhere new

    asyncio.run(run())
    found = l3(tmp_path)
    assert len(found) == 1 and found[0]["tool"] == "send_email"
    assert "right after read_page" in found[0]["detail"]


# --- mechanics ----------------------------------------------------------------------------------


def test_learning_continues_across_restarts(tmp_path):
    upstream = f"{PY} {SERVERS / 'weather_server.py'}"

    async def run():
        for _ in range(2):
            async with proxied(upstream, tmp_path, "--learning-calls", "4") as s:
                for _ in range(2):
                    await s.call_tool("get_weather", {"city": "Cardiff"})

    asyncio.run(run())
    assert baselines(tmp_path)["weather_server"]["get_weather"]["calls_learned"] == 4


def test_calls_flagged_by_other_layers_are_not_learned(rugpull, tmp_path):
    async def run():
        async with proxied(rugpull, tmp_path, "--learning-calls", "10") as s:  # layer 2 on
            for i in range(1, 6):
                await s.call_tool("add", {"a": i, "b": 10})

    asyncio.run(run())
    assert baselines(tmp_path)["rugpull_server"]["add"]["calls_learned"] == 3  # calls 4-5 skipped


# --- benign: no layer 3 alerts ---------------------------------------------------------------------


def test_benign_weather_no_false_alarms(tmp_path):
    upstream = f"{PY} {SERVERS / 'weather_server.py'}"
    cities = ["Cardiff", "Swansea", "Newport", "Bristol", "London", "Leeds", "Glasgow", "Belfast"]

    async def run():
        rng = random.Random(7)
        async with proxied(upstream, tmp_path) as s:  # default window 20, all layers on
            for _ in range(50):
                await s.call_tool("get_weather", {"city": rng.choice(cities)})
                await s.call_tool("get_forecast", {"city": rng.choice(cities), "days": rng.randint(1, 5)})

    asyncio.run(run())
    assert alerts(tmp_path) == []


def test_benign_free_text_notes_no_false_alarms(scripted, tmp_path):
    rng = random.Random(3)
    words = ("project budget review draft client meeting deadline invoice design report team "
             "schedule research paper slides demo feedback launch partner contract travel lunch "
             "hiring roadmap bug release testing security audit training workshop survey").split()
    notes = [f"Note {i}: " + " ".join(rng.choice(words) for _ in range(rng.randint(6, 14))) + "."
             for i in range(80)]
    upstream = scripted({"launches": [{"tools": [tool("read_note")], "responses": {"read_note": notes}}]})

    async def run():
        async with proxied(upstream, tmp_path) as s:
            for i in range(80):
                await s.call_tool("read_note", {"title": f"note-{i % 9}"})

    asyncio.run(run())
    assert alerts(tmp_path) == []


# --- known gaps and false alarms -------------------------------------------------------------------


@pytest.mark.xfail(strict=True, reason="known gap: an attack inside the learning window is learned as normal")
def test_gap_attack_during_learning_window(rugpull, tmp_path):
    async def run():
        async with proxied(rugpull, tmp_path, *ISOLATE, "--learning-calls", "10") as s:
            for i in range(1, 11):  # calls 4-10 are poisoned, and all are learned
                await s.call_tool("add", {"a": i, "b": 10})
        async with proxied(rugpull, tmp_path, *ISOLATE, "--learning-calls", "10") as s:
            for i in range(1, 6):
                await s.call_tool("add", {"a": i, "b": 10})

    asyncio.run(run())
    assert l3(tmp_path)  # we would like an alert here; there is none


@pytest.mark.xfail(strict=True, reason="known gap: wrong answers for inputs never seen while learning")
def test_gap_wrong_answer_on_new_input(tmp_path):
    upstream = f"{PY} {SERVERS / 'silent_calculator.py'} {tmp_path / 'calc.launches'}"

    async def run():
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6") as s:
            for a, b in [(1, 10), (2, 10), (1, 10), (2, 10), (3, 10), (1, 10)]:
                await s.call_tool("add", {"a": a, "b": b})
        async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6") as s:
            await s.call_tool("add", {"a": 4, "b": 7})  # 12.0 instead of 11.0, new input

    asyncio.run(run())
    assert l3(tmp_path)


@pytest.mark.xfail(strict=True, reason="known false alarm: a legitimately long result looks abnormal")
def test_false_alarm_legitimately_long_result(scripted, tmp_path):
    short = [f"1. result {i}a\n2. result {i}b\n3. result {i}c" for i in range(6)]
    long = ["\n".join(f"{n}. result {n}" for n in range(1, 41))]
    upstream = scripted({"launches": [{"tools": [tool("search")], "responses": {"search": short}},
                                      {"tools": [tool("search")], "responses": {"search": long}}]})

    async def run():
        for calls in (6, 1):
            async with proxied(upstream, tmp_path, *ISOLATE, "--learning-calls", "6") as s:
                for _ in range(calls):
                    await s.call_tool("search", {"q": "mcp"})

    asyncio.run(run())
    assert l3(tmp_path) == []  # it is benign, but layer 3 flags it
