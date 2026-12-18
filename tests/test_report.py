"""report.py: the per-tool summary of the audit log."""

from report import recent_alerts, summarise


def event(tool, kind, action, rules=(), layer="2-inspection"):
    return {"ts": "2026-12-18T10:00:00", "server": "srv", "event": kind, "tool": tool,
            "detections": [{"layer": layer, "rule": r, "severity": "alert"} for r in rules],
            "action": action}


def test_summary_counts_calls_alerts_and_pin_state():
    events = [
        event(None, "tools/list", "pass"),  # whole-list summary lines are skipped
        event("add", "tools/call", "pass"),
        event("add", "tools/call", "warn", ["note-to-assistant", "secrecy"]),
        event("add", "tools/list", "warn", ["definition-changed"], "1-pinning"),
    ]
    pins = {"servers": {"srv": {"approved": {"add": {"approved_by": "first-use"}},
                                "pending": {"add": {"reason": "changed"}}}}}
    baselines = {"srv": {"add": {"calls_learned": 1}}}
    row = summarise(events, pins, baselines)["srv/add"]
    assert row["calls"] == 2 and row["flagged_calls"] == 1 and row["listings_flagged"] == 1
    assert row["layers"] == {"2-inspection": 2, "1-pinning": 1}
    assert row["definition"] == "PENDING (changed)"
    assert row["baseline_calls_learned"] == 1
    assert len(recent_alerts(events, 10)) == 3
