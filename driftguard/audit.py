"""
audit.py - the audit log and the terminal alerts.

Audit log: one JSON object per line (JSONL), only ever appended to. Each line
records one event the proxy saw:

    {"ts": "...", "server": "rugpull_server", "event": "tools/call", "tool": "add",
     "arguments": {...}, "result_summary": "...", "detections": [...], "action": "warn"}

Terminal alerts go to stderr, never stdout: over stdio, stdout carries the MCP
protocol itself, so printing there would corrupt the connection. Claude Desktop
and Claude Code save a server's stderr in their MCP logs.

PRIVACY: the log stores tool arguments and the start of every result. If a tool
handles secrets, so will this file. Keep it local and protect it accordingly.
"""

import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_STRING = 500  # long strings in the log are cut to this many characters


@dataclass
class Detection:
    """One thing a detection layer noticed."""

    layer: str  # e.g. "1-pinning"
    rule: str  # short machine-readable id, e.g. "definition-changed"
    message: str  # one readable sentence for the alert
    detail: str = ""  # optional longer text, e.g. the diff
    severity: str = "alert"  # "alert" triggers the policy action; "info" is logged and
    #                          printed as [info]; "note" is logged only (never printed)


@dataclass
class AuditEvent:
    server: str
    event: str  # "tools/list", "tools/call", ...
    tool: str | None = None
    arguments: Any = None
    result_summary: str = ""
    detections: list[Detection] = field(default_factory=list)
    action: str = "pass"  # pass / log / warn / block


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: AuditEvent) -> None:
        record = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
        record.update(asdict(event))
        record["arguments"] = _shorten(record["arguments"])
        # Mode "a" = append. We never rewrite earlier lines.
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def print_alerts(event: AuditEvent, also_to: Path | None = None) -> None:
    """Print what happened to stderr, in a form a person can read at a glance.

    Format:  [ALERT] rugpull_server/add: output contains ... (rule: x) -> warn
    "log" actions stay silent (log file only). Info-level notes print as [info].

    If `also_to` is given, the same lines are appended to that file with a
    timestamp. Clients such as Claude Code hide a server's stderr, so
    `tail -f ~/.driftguard/alerts.log` is the easy way to watch alerts live.
    """
    lines = _alert_lines(event)
    for line in lines:
        print(line, file=sys.stderr)
    if also_to is not None and lines:
        stamp = datetime.now().strftime("%H:%M:%S")
        with open(also_to, "a", encoding="utf-8") as f:
            for line in lines:
                f.write(f"{stamp} {line}\n" if not line.startswith("    ") else f"         {line}\n")


def _alert_lines(event: AuditEvent) -> list[str]:
    out = []
    where = f"{event.server}/{event.tool}" if event.tool else event.server
    for d in event.detections:
        if d.severity == "note":
            continue
        if d.severity == "info":
            out.append(f"[info] {where}: {d.message}")
            continue
        if event.action == "log":
            continue
        label = "BLOCKED" if event.action == "block" else "ALERT"
        out.append(f"[{label}] {where}: {d.message} (rule: {d.rule}, layer {d.layer}) -> {event.action}")
        out.extend(f"    {line}" for line in d.detail.splitlines())
    return out


def summarise_result(result: dict[str, Any] | None, limit: int = 200) -> str:
    """A short text summary of a tools/call result, for the audit log."""
    if not result:
        return ""
    texts = [part.get("text", "") for part in result.get("content", []) if part.get("type") == "text"]
    other = [part.get("type") for part in result.get("content", []) if part.get("type") != "text"]
    text = "\n".join(texts)
    summary = text[:limit] + ("..." if len(text) > limit else "")
    if other:
        summary += f" [+{len(other)} non-text part(s): {', '.join(other)}]"
    if result.get("isError"):
        summary = "[isError] " + summary
    return summary


def _shorten(value: Any) -> Any:
    """Cut long strings (recursively) so one huge argument cannot bloat the log."""
    if isinstance(value, str) and len(value) > MAX_STRING:
        return value[:MAX_STRING] + f"...[{len(value) - MAX_STRING} more chars]"
    if isinstance(value, dict):
        return {k: _shorten(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shorten(v) for v in value]
    return value
