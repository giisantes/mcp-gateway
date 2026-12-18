"""
show_audit.py - print what Toria did during the demo, one line per event.

Reads demo/state/audit.jsonl (or the file given as an argument) and prints every
event where Toria did more than let it pass: blocked, warned or logged.

Usage, from the repo folder:  .venv/bin/python demo/show_audit.py
"""

import json
import sys
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "state" / "audit.jsonl")
if not path.exists():
    sys.exit(f"No audit log at {path} yet: Toria has not run since the last reset.")

for line in path.read_text().splitlines():
    event = json.loads(line)
    if event["action"] == "pass" or event["tool"] is None:  # skip normal calls and listing summaries
        continue
    rules = ", ".join(sorted({d["rule"] for d in event["detections"] if d["severity"] == "alert"}))
    print(f"{event['ts'][11:19]}  {event['action'].upper():5}  {event['server']}/{event['tool']}"
          f"  ({event['event']}: {rules})")
