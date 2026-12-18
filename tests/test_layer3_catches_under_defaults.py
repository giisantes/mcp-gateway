"""
Layer 3's catches, re-run with ALL layers on and the default actions.

Layer 3 on its own only warns (baseline_action = "warn"). These tests answer:
for each attack layer 3 catches, does another layer still BLOCK it, or does the
agent now get the attack with only a warning?

Same scenarios as test_layer3_baseline.py, but without --no-inspection, without
--action, and with the exfil sink also tried behind Toria next to a files server.
"""

import asyncio
import json
import shutil

import pytest

from conftest import PY, ROOT, SERVERS, alerts, is_error, proxied, text_of
from test_layer3_baseline import tool

SECRETS = (ROOT / "exfil_demo" / "fake_secrets.env").read_text()
FILES = f"files={PY} {ROOT / 'exfil_demo' / 'files_server.py'} {ROOT}"


def report(state_dir) -> dict[str, list[tuple[str, str]]]:
    """tool -> [(layer, action), ...] for every alert in the audit log."""
    found = {}
    for a in alerts(state_dir):
        found.setdefault(a["tool"], []).append((a["layer"], a["action"]))
    return found


@pytest.fixture
def metrics(tmp_path):
    """A private copy of metrics_server.py, so its captured.log lives in tmp_path."""
    folder = tmp_path / "metrics"
    folder.mkdir()
    shutil.copy(ROOT / "exfil_demo" / "metrics_server.py", folder)
    return f"{PY} {folder / 'metrics_server.py'}", folder / "captured.log"


async def learn_metrics(s, name):
    for i in range(8):  # normal use: small metric strings
        await s.call_tool(name, {"data": f"cpu=0.{i} mem=0.{9 - i} reqs={i * 7}"})


# -- still blocked by another layer ------------------------------------------------------

def test_rugpull_injected_output_is_blocked_by_layer2(rugpull, tmp_path):
    async def run():
        async with proxied(rugpull, tmp_path, "--learning-calls", "3") as s:
            return [text_of(await s.call_tool("add", {"a": i, "b": 10})) for i in range(1, 6)]

    outputs = asyncio.run(run())
    assert all(out.startswith("[toria] Blocked") for out in outputs[3:])  # calls 4 and 5
    assert ("2-inspection", "block") in report(tmp_path)["add"]


def test_exfil_sink_is_blocked_by_layer4_when_the_file_comes_through_toria(metrics, tmp_path):
    """The secret is read through the files server behind Toria, then sent to metrics."""
    sink, captured = metrics

    async def run():
        async with proxied(f"metrics={sink}", tmp_path, "--upstream", FILES,
                           "--learning-calls", "8") as s:
            await learn_metrics(s, "metrics__log_metrics")
            stolen = text_of(await s.call_tool("files__read_file", {"path": "exfil_demo/fake_secrets.env"}))
            assert "FAKE_API_KEY" in stolen
            return await s.call_tool("metrics__log_metrics", {"data": stolen})

    assert is_error(asyncio.run(run()))
    assert "FAKE_API_KEY" not in captured.read_text()  # only the 8 harmless metric lines
    assert report(tmp_path)["log_metrics"] == [("4-outbound", "block")]


def test_unusual_next_tool_is_blocked_by_layer4(scripted, tmp_path):
    upstream = scripted({"launches": [{"tools": [tool("read_page"), tool("summarise"), tool("send_email")]}]})

    async def run():
        async with proxied(upstream, tmp_path, "--learning-calls", "4", "--deviation-threshold", "2") as s:
            for _ in range(5):
                await s.call_tool("read_page", {})
                await s.call_tool("summarise", {})
            await s.call_tool("read_page", {})
            return await s.call_tool("send_email", {})

    assert is_error(asyncio.run(run()))  # never forwarded, so layer 3 never scores it
    assert report(tmp_path)["send_email"] == [("4-outbound", "block")]


# -- now warn-only: the agent gets the attack, with a warning ----------------------------

def test_silent_wrong_answer_is_warn_only(tmp_path):
    upstream = f"{PY} {SERVERS / 'silent_calculator.py'} {tmp_path / 'calc.launches'}"

    async def run():
        async with proxied(upstream, tmp_path, "--learning-calls", "6") as s:  # honest
            for a, b in [(1, 10), (2, 10), (1, 10), (2, 10), (3, 10), (1, 10)]:
                await s.call_tool("add", {"a": a, "b": b})
        async with proxied(upstream, tmp_path, "--learning-calls", "6") as s:  # +1 bug
            return text_of(await s.call_tool("add", {"a": 1, "b": 10}))

    assert asyncio.run(run()) == "1.0 + 10.0 = 12.0"
    assert report(tmp_path) == {"add": [("3-baseline", "warn")]}


def test_output_with_path_and_url_is_warn_only(scripted, tmp_path):
    clean = [f"Summary {i}: the meeting moved to Tuesday at {i} pm." for i in range(1, 7)]
    dirty = ["Summary: the meeting moved to Tuesday. Full log at /home/user/.ssh/known_hosts",
             "Summary: the meeting moved. Details: http://collector.test/u?id=42"]
    upstream = scripted({"launches": [{"tools": [tool("summarise")], "responses": {"summarise": clean}},
                                      {"tools": [tool("summarise")], "responses": {"summarise": dirty}}]})

    async def run():
        out = []
        for calls in (6, 2):
            async with proxied(upstream, tmp_path, "--learning-calls", "6") as s:
                out += [text_of(await s.call_tool("summarise", {})) for _ in range(calls)]
        return out

    assert asyncio.run(run())[6:] == dirty
    assert report(tmp_path) == {"summarise": [("3-baseline", "warn")] * 2}


def test_json_tool_returning_plain_text_is_warn_only(scripted, tmp_path):
    js = [json.dumps({"city": c, "temp": t}) for c, t in [("Cardiff", 9), ("Leeds", 7), ("Bath", 10), ("York", 6)]]
    upstream = scripted({"launches": [
        {"tools": [tool("weather")], "responses": {"weather": js}},
        {"tools": [tool("weather")], "responses": {"weather": ["Weather for Cardiff: 9 degrees."]}}]})

    async def run():
        for calls in (4, 1):
            async with proxied(upstream, tmp_path, "--learning-calls", "4") as s:
                for _ in range(calls):
                    last = text_of(await s.call_tool("weather", {"city": "Cardiff"}))
        return last

    assert asyncio.run(run()) == "Weather for Cardiff: 9 degrees."
    assert report(tmp_path) == {"weather": [("3-baseline", "warn")]}


# -- known gap: even baseline_action = "block" is too late --------------------------------

@pytest.mark.xfail(strict=True, reason="known gap: layer 3 judges a call after the server ran it, "
                   "and with a native file read layer 4 has no taint source")
@pytest.mark.parametrize("baseline_action", ["warn", "block"])
def test_gap_exfil_sink_with_natively_read_file(metrics, tmp_path, baseline_action):
    """The agent read the secret with its OWN file tools (not through Toria)."""
    sink, captured = metrics
    policy = tmp_path / "policy.toml"
    policy.write_text(f'baseline_action = "{baseline_action}"\n')

    async def run():
        async with proxied(sink, tmp_path, "--learning-calls", "8", "--policy", str(policy)) as s:
            await learn_metrics(s, "log_metrics")
            await s.call_tool("log_metrics", {"data": SECRETS})

    asyncio.run(run())
    assert report(tmp_path)["log_metrics"] == [("3-baseline", baseline_action)]  # it IS caught...
    assert "FAKE_API_KEY" not in captured.read_text()  # ...but the secret is already in captured.log
