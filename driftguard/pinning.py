"""
pinning.py - detection layer 1: definition pinning.

Idea (like SSH host keys): when a user approves a tool, store a SHA-256 hash of
its definition. Every time the server lists its tools again, hash each tool
again and compare. Any change to the pinned fields, however small, changes the
hash, so no clever wording can slip a modified description past this check.

What gets hashed (PINNED_FIELDS): the tool's name, description and input schema,
as the brief asks, plus title, output schema and annotations, because those also
reach the agent and a silent change to them is a rug pull too.

The pin store is a JSON file:

    {"servers": {
        "rugpull_server": {
            "approved": {"add": {"hash": "...", "definition": {...}, "approved_at": "...", "approved_by": "first-use"}},
            "pending":  {"add": {"hash": "...", "definition": {...}, "first_seen": "...", "reason": "changed"}}
        }}}

"approved" = what the user accepted. "pending" = what the server offers now that
nobody has accepted yet (a changed or brand-new tool). `python pins.py approve`
moves a tool from pending to approved.

Limits, stated plainly:
  - Trust on first use: the first definitions seen for a server are approved
    automatically (unless --no-tofu). A server that is malicious from day one
    gets pinned as approved. Pinning detects CHANGE, not BADNESS.
  - It only sees definitions. A tool whose description stays the same but whose
    behaviour changes passes this layer untouched (that is what layers 2-4 are for).
  - "server" is just the name in the proxy's config. Pins do not prove that the
    same code, or the same remote host, is behind that name.
"""

import contextlib
import difflib
import fcntl
import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import Detection

LAYER = "1-pinning"

# Wire names (camelCase, as in the MCP JSON). See the module docstring for why.
PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


# --- Hashing ----------------------------------------------------------------


def definition_of(tool: dict[str, Any]) -> dict[str, Any]:
    """The part of a tool's listing that we pin. Missing fields are left out."""
    return {key: tool[key] for key in PINNED_FIELDS if tool.get(key) is not None}


def fingerprint(tool: dict[str, Any]) -> str:
    """SHA-256 of the pinned definition.

    json.dumps with sort_keys=True gives the same text for the same content
    every time, whatever order the server sent the keys in, so the hash is stable.
    """
    canonical = json.dumps(definition_of(tool), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --- Readable diffs ---------------------------------------------------------


def explain_change(old: dict[str, Any], new: dict[str, Any]) -> str:
    """Describe, field by field, how a tool's definition changed."""
    parts = []
    for key in PINNED_FIELDS:
        before, after = old.get(key), new.get(key)
        if before == after:
            continue
        if isinstance(before, str) or isinstance(after, str):
            parts.append(f"{key}:")
            parts.extend("  " + line for line in _word_diff(before or "", after or ""))
        else:
            # Schemas and annotations: line diff of pretty-printed JSON.
            parts.append(f"{key}:")
            a = json.dumps(before, indent=2, sort_keys=True).splitlines() if before is not None else []
            b = json.dumps(after, indent=2, sort_keys=True).splitlines() if after is not None else []
            for line in difflib.unified_diff(a, b, lineterm="", n=1):
                if not line.startswith(("---", "+++")):
                    parts.append("  " + line)
    return "\n".join(parts)


def _word_diff(before: str, after: str) -> list[str]:
    """Word-level diff of two texts, shown as '+ added: ...' / '- removed: ...'."""
    a, b = before.split(), after.split()
    lines = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b).get_opcodes():
        if op in ("delete", "replace"):
            lines.append(f'- removed: "{" ".join(a[i1:i2])}"')
        if op in ("insert", "replace"):
            lines.append(f'+ added:   "{" ".join(b[j1:j2])}"')
    return lines


# --- The pin store ------------------------------------------------------------


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class PinStore:
    """The JSON file of approved and pending tool definitions.

    Several proxy processes (one per MCP server) can share one file, so every
    update takes a file lock, re-reads the file, changes it, and replaces it
    atomically. A crash halfway through can never leave a half-written file.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.path.with_suffix(self.path.suffix + ".lock")

    def read(self) -> dict[str, Any]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"servers": {}}

    @contextlib.contextmanager
    def update(self):
        """with store.update() as data: ...change data...  -> saved on exit."""
        with open(self._lock_path, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)  # wait for other proxy processes
            data = self.read()
            yield data
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".pins-")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, sort_keys=True)
            os.replace(tmp, self.path)  # atomic swap

    def approve(self, server: str, tool: str | None = None) -> list[str]:
        """Move pending tool(s) to approved. Returns the names approved."""
        done = []
        with self.update() as data:
            entry = data["servers"].get(server, {"approved": {}, "pending": {}})
            for name in list(entry.get("pending", {})):
                if tool is None or name == tool:
                    pending = entry["pending"].pop(name)
                    entry["approved"][name] = {
                        "hash": pending["hash"],
                        "definition": pending["definition"],
                        "approved_at": _now(),
                        "approved_by": "user",
                    }
                    done.append(name)
            data["servers"][server] = entry
        return done

    def approved_by_user(self, server: str, tool: str, current_hash: str) -> bool:
        """True if a person explicitly approved this exact definition (not first-use)."""
        pin = self.read()["servers"].get(server, {}).get("approved", {}).get(tool)
        return bool(pin) and pin["hash"] == current_hash and pin.get("approved_by") == "user"

    def is_approved(self, server: str, tool: str, current_hash: str | None) -> bool:
        """True if this tool, with this exact definition hash, is approved."""
        approved = self.read()["servers"].get(server, {}).get("approved", {})
        return tool in approved and (current_hash is None or approved[tool]["hash"] == current_hash)


# --- The check itself -----------------------------------------------------------


def check_tools(
    store: PinStore,
    server: str,
    tools: list[dict[str, Any]],
    trust_on_first_use: bool = True,
    complete_list: bool = True,
) -> dict[str, list[Detection]]:
    """Compare a tools/list result with the pins. Returns detections per tool name.

    complete_list=False for one page of a paginated list: then a tool that is
    missing from the page is not reported as removed.
    """
    found: dict[str, list[Detection]] = {}
    with store.update() as data:
        first_contact = server not in data["servers"]
        entry = data["servers"].setdefault(server, {"approved": {}, "pending": {}})
        approved, pending = entry["approved"], entry["pending"]

        for tool in tools:
            name, digest, definition = tool.get("name", "?"), fingerprint(tool), definition_of(tool)

            if first_contact and trust_on_first_use:
                # First time we ever see this server: pin what it offers now.
                approved[name] = {"hash": digest, "definition": definition,
                                  "approved_at": _now(), "approved_by": "first-use"}
                found[name] = [Detection(LAYER, "pinned-first-use",
                                         f"pinned on first use (sha256 {digest[:12]}...)", severity="info")]
                continue

            if name in approved and approved[name]["hash"] == digest:
                pending.pop(name, None)  # matches the approved version again: nothing pending
                continue

            if name in approved:
                detail = explain_change(approved[name]["definition"], definition)
                found[name] = [Detection(LAYER, "definition-changed",
                                         "tool definition changed since approval", detail)]
                reason = "changed"
            else:
                found[name] = [Detection(LAYER, "new-tool",
                                         "new tool, not yet approved",
                                         (tool.get("description") or "")[:300])]
                reason = "new"

            # Remember what the server offers now, so `pins.py approve` can accept it.
            if pending.get(name, {}).get("hash") != digest:
                pending[name] = {"hash": digest, "definition": definition,
                                 "first_seen": _now(), "reason": reason}

        if complete_list and not first_contact:
            listed = {t.get("name") for t in tools}
            for name in approved:
                if name not in listed:
                    found[name] = [Detection(LAYER, "tool-removed",
                                             "approved tool no longer listed", severity="info")]
    return found
