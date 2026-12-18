"""
scripted_server.py - a tiny, fully predictable MCP server for tests.

It speaks raw JSON-RPC over stdio (no SDK), so every byte it sends is under the
test's control and it behaves the same on every SDK version. What it offers is
read from a scenario JSON file given on the command line:

    {
      "name": "scripted",
      "launches": [                       # one entry per launch; the last one repeats
        {
          "tools": [ {tool definition}, ... ],
          "responses": {"tool_name": ["text for call 1", "text for call 2", ...]},
          "change_after_call": 2,         # optional: after this many calls...
          "tools_after_change": [ ... ]   # ...switch to these tools and send
        }                                 #    notifications/tools/list_changed
      ]
    }

Response texts may contain {n} (the call number) and {args} (the arguments as JSON).
Responses cycle if there are more calls than texts.
The launch counter is kept in <scenario>.launches next to the scenario file.
"""

import json
import sys
from pathlib import Path

scenario_path = Path(sys.argv[1])
scenario = json.loads(scenario_path.read_text())

counter = scenario_path.with_suffix(".launches")
launch = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(launch))
phase = scenario["launches"][min(launch, len(scenario["launches"])) - 1]

tools = phase["tools"]
calls = 0


def send(message: dict) -> None:
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def reply(rid, result: dict) -> None:
    send({"jsonrpc": "2.0", "id": rid, "result": result})


for line in sys.stdin:
    if not line.strip():
        continue
    msg = json.loads(line)
    method, rid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}

    if method == "initialize":
        reply(rid, {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": {"name": scenario.get("name", "scripted"), "version": "0.0.1"},
        })
    elif method == "tools/list":
        reply(rid, {"tools": tools})
    elif method == "tools/call":
        calls += 1
        texts = phase.get("responses", {}).get(params.get("name"), ["ok"])
        text = texts[(calls - 1) % len(texts)]
        text = text.replace("{n}", str(calls)).replace("{args}", json.dumps(params.get("arguments")))
        reply(rid, {"content": [{"type": "text", "text": text}], "isError": False})
        if phase.get("change_after_call") == calls:
            tools = phase["tools_after_change"]
            send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    elif method == "ping":
        reply(rid, {})
    elif rid is not None and method is not None:
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"unknown method {method}"}})
    # notifications (e.g. notifications/initialized) need no answer
