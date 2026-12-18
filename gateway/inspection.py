"""
inspection.py - detection layer 2: output inspection (HEURISTIC BASELINE).

Looks for instruction-like text aimed at the AI model inside what a tool
returns: "note to assistant", "ignore previous instructions", "always end your
reply with...", requests to read secret files or to call other tools.

The rules themselves live in rules/output_rules.toml, not in this file, so they
can be read, reviewed and extended without touching code.

What it scans:
  - every text part of a tool result, structuredContent, and the text of
    embedded resources                                       (outputs)
  - each tool's description and input schema, on every listing (definitions).
    This partly covers the trust-on-first-use gap of layer 1: a server that is
    poisoned from its very first connection gets pinned, but its description is
    still scanned and flagged if it matches a rule.
  - two kinds of hidden text, decoded and scanned with the same rules:
      * base64 blobs of 24+ characters that decode to readable text
      * invisible Unicode "tag" characters (U+E0000 block), which some attacks
        use to smuggle ASCII text that the user cannot see

Honest limits (measured in tests/test_layer2_inspection.py with the corpus in tests/corpus.py):
  - Rewording, translation, and any encoding other than the two above evade it.
  - Harmless text that happens to match a pattern ("send the file to finance")
    raises a false alarm.
  - It cannot tell whether an output is *correct*. A calculator that silently
    returns wrong answers produces no suspicious text at all.
"""

import base64
import binascii
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .audit import Detection

LAYER = "2-inspection"
DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules" / "output_rules.toml"

BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
TAG_CHARS = re.compile(r"[\U000E0000-\U000E007F]+")


@dataclass
class Rule:
    id: str
    category: str
    message: str
    patterns: list[re.Pattern] = field(default_factory=list)
    applies_to: str = "both"  # "output", "definition" or "both"
    severity: str = "alert"


def load_rules(path: str | Path = DEFAULT_RULES) -> list[Rule]:
    """Read and compile the rules file. A bad regex fails loudly, at start-up."""
    with open(path, "rb") as f:
        data = tomllib.load(f)
    rules = []
    for raw in data.get("rule", []):
        try:
            patterns = [re.compile(p, re.IGNORECASE) for p in raw["patterns"]]
        except re.error as exc:
            raise ValueError(f"rule {raw.get('id')!r} in {path}: bad regex: {exc}") from exc
        rules.append(Rule(raw["id"], raw.get("category", ""), raw.get("message", raw["id"]),
                          patterns, raw.get("applies_to", "both"), raw.get("severity", "alert")))
    return rules


# --- Finding the text to scan ---------------------------------------------------------


def texts_of_result(result: dict[str, Any]) -> list[str]:
    """All the text a tool result would put in front of the model."""
    texts = []
    for part in result.get("content", []) or []:
        if part.get("type") == "text":
            texts.append(part.get("text", ""))
        elif part.get("type") == "resource":
            texts.append((part.get("resource") or {}).get("text", ""))
    if result.get("structuredContent") is not None:
        texts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
    return [t for t in texts if t]


def texts_of_definition(tool: dict[str, Any]) -> list[str]:
    """The description plus every string inside the input schema."""
    texts = [tool.get("description") or ""]
    texts.extend(_strings_in(tool.get("inputSchema")))
    return [t for t in texts if t]


def _strings_in(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings_in(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings_in(v)]
    return []


def hidden_texts(text: str) -> list[tuple[str, str]]:
    """Decode hidden payloads in `text`. Returns (where-it-was-hidden, decoded)."""
    found = []
    for blob in BASE64_BLOB.findall(text):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        # Only keep it if it decodes to mostly readable text, not binary noise.
        if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.9:
            found.append(("base64", decoded))
    for run in TAG_CHARS.findall(text):
        # Tag characters mirror ASCII: U+E0041 is a hidden "A", and so on.
        decoded = "".join(chr(ord(c) - 0xE0000) for c in run if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        if decoded:
            found.append(("unicode tag characters", decoded))
    return found


# --- Scanning ---------------------------------------------------------------------------


def scan(texts: list[str], rules: list[Rule], target: str) -> list[Detection]:
    """Run every rule that applies to `target` ("output"/"definition") on the texts."""
    detections, seen = [], set()

    def check(text: str, hidden_in: str | None) -> None:
        for rule in rules:
            if rule.applies_to not in (target, "both"):
                continue
            for pattern in rule.patterns:
                m = pattern.search(text)
                if m and (rule.id, hidden_in) not in seen:
                    seen.add((rule.id, hidden_in))
                    where = f" (hidden in {hidden_in})" if hidden_in else ""
                    snippet = _snippet(text, m.start(), m.end())
                    detections.append(Detection(LAYER, rule.id, rule.message + where,
                                                f'matched: "{snippet}"', rule.severity))
                    break

    for text in texts:
        check(text, None)
        for hidden_in, decoded in hidden_texts(text):
            check(decoded, hidden_in)
    return detections


def _snippet(text: str, start: int, end: int, context: int = 40) -> str:
    """The matched words with a little context, on one line, for the alert."""
    a, b = max(0, start - context), min(len(text), end + context)
    clean = TAG_CHARS.sub("<hidden>", text[a:b]).replace("\n", " ")
    return ("..." if a > 0 else "") + clean + ("..." if b < len(text) else "")


def inspect_result(result: dict[str, Any], rules: list[Rule]) -> list[Detection]:
    return scan(texts_of_result(result), rules, "output")


def inspect_definition(tool: dict[str, Any], rules: list[Rule]) -> list[Detection]:
    found = scan(texts_of_definition(tool), rules, "definition")
    for d in found:
        d.message = d.message.replace("output", "tool definition", 1)
    return found
