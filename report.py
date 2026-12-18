"""
report.py - summarise the Driftguard audit log, per tool.

    python report.py                         uses ~/.driftguard
    python report.py --state-dir DIR         another state directory
    python report.py --recent 20             also list the 20 most recent alerts
    python report.py --json                  machine-readable output

For each server/tool it shows: how many calls went through, how many were
flagged and by which layer and rule, what action was taken (pass / log / warn /
block), whether the tool's definition is approved or has a pending change, and
how far its behavioural baseline has got.
"""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

DEFAULT_STATE_DIR = Path.home() / ".driftguard"


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    events = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            events.append(json.loads(line))
        except ValueError:
            print(f"warning: skipping unreadable line {n} of {path}")
    return events


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def summarise(events: list[dict], pins: dict, baselines: dict) -> dict:
    """Build one summary row per server/tool."""
    rows: dict[str, dict] = defaultdict(lambda: {
        "calls": 0, "flagged_calls": 0, "listings_flagged": 0,
        "actions": Counter(), "layers": Counter(), "rules": Counter(),
        "first_seen": None, "last_seen": None,
    })
    for e in events:
        if not e.get("tool"):
            continue  # summary lines for a whole tools/list
        row = rows[f"{e['server']}/{e['tool']}"]
        row["first_seen"] = row["first_seen"] or e["ts"]
        row["last_seen"] = e["ts"]
        alerts = [d for d in e["detections"] if d["severity"] == "alert"]
        if e["event"] == "tools/call":
            row["calls"] += 1
            row["flagged_calls"] += bool(alerts)
            row["actions"][e["action"]] += 1
        elif alerts:
            row["listings_flagged"] += 1
            row["actions"][e["action"]] += 1
        for d in alerts:
            row["layers"][d["layer"]] += 1
            row["rules"][d["rule"]] += 1

    for key, row in rows.items():
        server, tool = key.split("/", 1)
        entry = pins.get("servers", {}).get(server, {})
        if tool in entry.get("pending", {}):
            row["definition"] = f"PENDING ({entry['pending'][tool]['reason']})"
        elif tool in entry.get("approved", {}):
            row["definition"] = f"approved ({entry['approved'][tool]['approved_by']})"
        else:
            row["definition"] = "unknown"
        profile = baselines.get(server, {}).get(tool)
        row["baseline_calls_learned"] = profile["calls_learned"] if profile else 0
    return dict(sorted(rows.items()))


def recent_alerts(events: list[dict], n: int) -> list[str]:
    lines = []
    for e in events:
        for d in e["detections"]:
            if d["severity"] == "alert":
                where = f"{e['server']}/{e['tool']}" if e.get("tool") else e["server"]
                lines.append(f"{e['ts'][:19]}  {where:32} {e['action']:6} {d['rule']} ({d['layer']})")
    return lines[-n:]


def main() -> None:
    p = argparse.ArgumentParser(description="Summarise the Driftguard audit log per tool")
    p.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR))
    p.add_argument("--recent", type=int, default=10, help="how many recent alerts to list")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    state = Path(args.state_dir).expanduser()
    events = load_jsonl(state / "audit.jsonl")
    rows = summarise(events, load_json(state / "pins.json"), load_json(state / "baselines.json"))

    if args.json:
        print(json.dumps(rows, indent=2, default=dict))
        return
    if not events:
        print(f"No audit log at {state / 'audit.jsonl'}")
        return

    print(f"Driftguard report: {state / 'audit.jsonl'}")
    print(f"{len(events)} events, {events[0]['ts'][:19]} to {events[-1]['ts'][:19]}\n")
    header = f"{'server/tool':34} {'calls':>5} {'flagged':>7}  {'actions':24} {'definition':22} {'baseline':>8}"
    print(header)
    print("-" * len(header))
    for key, r in rows.items():
        actions = ", ".join(f"{a} {n}" for a, n in sorted(r["actions"].items()))
        flagged = r["flagged_calls"] + r["listings_flagged"]
        print(f"{key:34} {r['calls']:>5} {flagged:>7}  {actions:24} {r['definition']:22} "
              f"{r['baseline_calls_learned']:>8}")
        if r["rules"]:
            by_layer = ", ".join(f"{layer}: {n}" for layer, n in sorted(r["layers"].items()))
            rules = ", ".join(f"{rule} x{n}" for rule, n in r["rules"].most_common())
            print(f"{'':34}   layers  {by_layer}")
            print(f"{'':34}   rules   {rules}")
    print("\n'flagged' counts calls and tool listings with at least one alert.")
    print("'baseline' is how many calls layer 3 has learned from for that tool.")

    recent = recent_alerts(events, args.recent)
    if recent:
        print(f"\nMost recent alerts ({len(recent)}):")
        for line in recent:
            print("  " + line)


if __name__ == "__main__":
    main()
