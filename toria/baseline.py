"""
baseline.py - detection layer 3: behavioural baseline.

Idea: a tool's definition can stay identical while its BEHAVIOUR changes. So
for the first N calls of each tool (the learning window, default 20) we record
what normal looks like. After that, every call is compared with that profile
and gets a deviation score. Each point in the score comes with a plain-English
reason, so every alert can be explained line by line. No machine learning:
only counts, min/max ranges and set membership.

What the profile records, per tool                      Points if a later call breaks it
--------------------------------------------------------------------------------------------
output type (text, JSON object, JSON array, empty...)    3  type never seen while learning
                                                          1  an error, if it never errored
JSON keys at the top level                               2  new keys    1  usual keys missing
output length range                                      2  outside [0.5 x min, 1.5 x max + 40]
                                                          3  far outside (> 3 x max + 200)
words used (numbers ignored), if the tool's wording      2  most words are new (see below)
  was stable while learning
URLs, file paths, email addresses, credential-like       3  each kind that never appeared
  text in the output                                     2  a URL to a never-seen domain
the same input always gave the same output               3  same arguments, different output
argument names, argument length, and paths / URLs /      1  new argument name
  emails / credential-like text in the arguments          2  argument length out of range
                                                          3  credential-like text   2  path/URL/email
which tool the agent called next                         2  a next tool never seen while learning

A call whose score reaches the threshold (default 3) raises an alert. Lower
scores are still written to the audit log as notes, so they show up in report.py.

"Wording was stable": during the second half of the learning window we measure
how many of each output's words were new. A calculator or a templated status
message reuses the same words, so a sudden paragraph of new words stands out.
A search or notes tool always says new things, so for those the word check
switches itself off (otherwise it would alarm constantly).

Calls that another layer already flagged are NOT learned from, so an obvious
attack during the learning window does not become "normal".

Honest limits:
  - Anything malicious that happens inside the learning window and is not
    caught by layers 1-2 becomes part of "normal" (slow drift, early attacks).
  - A change that keeps the same shape, length and words is invisible, e.g. a
    calculator that returns wrong numbers for inputs it was never asked before.
  - Legitimately unusual outputs (a search that suddenly returns 50 results)
    raise false alarms.
  - "Which tool comes next" only sees tools behind this same proxy process.
    Cross-server sequences are layer 4's job.
"""

import hashlib
import json
import re
from typing import Any

from .audit import Detection
from .store import JsonStore

LAYER = "3-baseline"

URL = re.compile(r"\bhttps?://[^\s\"'<>)\]]+", re.I)
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]*\w\b")
# A path: /a/b, ~/a, ./a, ../a or C:\a, not preceded by a letter or digit (so
# "km/h" and dates like 2026/12/01 do not count).
PATH = re.compile(r"(?<![\w/])(?:~|\.{1,2})?/(?:[\w.-]+/)*[\w.-]*[\w]|\b[A-Za-z]:\\[\w\\. -]+")
SECRET = re.compile(
    r"\b[\w-]*(api[_-]?key|secret|passw(or)?d|token|private[_-]?key)[\w-]*\s*[=:]\s*\S{4,}"
    r"|\bsk-[A-Za-z0-9-]{8,}|\bAKIA[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----", re.I)
WORD = re.compile(r"[a-z]{2,}")

MAX_VOCAB = 3000  # cap on remembered words per tool
MAX_IO_PAIRS = 500  # cap on remembered input -> output pairs per tool


# --- 1. Turning one call into a few simple facts ("features") ---------------------------


def _text_of(result: dict[str, Any]) -> str:
    parts = [p.get("text", "") for p in result.get("content", []) or [] if p.get("type") == "text"]
    return "\n".join(parts)


def _content_flags(text: str) -> dict[str, bool]:
    without_urls = URL.sub(" ", text)
    return {
        "a URL": bool(URL.search(text)),
        "a file path": bool(PATH.search(without_urls)),
        "an email address": bool(EMAIL.search(text)),
        "credential-like text": bool(SECRET.search(text)),
    }


def _domains(text: str) -> set[str]:
    return {re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].lower() for u in URL.findall(text)}


def _sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:16]


def extract_features(arguments: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """The facts about one call that the profile learns and later compares."""
    text = _text_of(result)
    kind, keys = "text", []
    if result.get("isError"):
        kind = "error"
    elif not text.strip():
        kind = "empty" if not result.get("content") else "non-text"
    else:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                kind, keys = "JSON object", sorted(parsed)
            elif isinstance(parsed, list):
                kind = "JSON array"
        except ValueError:
            pass
    arg_text = json.dumps(arguments or {}, sort_keys=True, ensure_ascii=False)
    return {
        "kind": kind,
        "keys": keys,
        "length": len(text),
        "flags": _content_flags(text),
        "domains": sorted(_domains(text)),
        "words": sorted(set(WORD.findall(text.lower()))),
        "arg_names": sorted((arguments or {}).keys()),
        "arg_length": len(arg_text),
        "arg_flags": _content_flags(arg_text),
        "io": [_sha(arguments or {}), _sha(text)],
    }


# --- 2. The profile ------------------------------------------------------------------


def new_profile() -> dict[str, Any]:
    return {
        "calls_learned": 0, "kinds": {}, "keys": {}, "length": None, "flags": {},
        "domains": [], "vocab": [], "late_novelty": [], "arg_names": [],
        "arg_length": None, "arg_flags": {}, "io": {}, "io_repeats": 0, "io_conflicts": 0,
        "next_tools": {}, "transitions_learned": 0,
    }


def _novelty(words: list[str], vocab: set[str]) -> float:
    """Fraction of an output's distinct words that are not in the vocabulary."""
    return sum(w not in vocab for w in words) / len(words) if words else 0.0


def learn(profile: dict[str, Any], f: dict[str, Any], window: int) -> None:
    """Add one normal call to the profile."""
    n = profile["calls_learned"]
    vocab = set(profile["vocab"])
    if n >= window // 2:  # second half: how much new wording does this tool produce?
        profile["late_novelty"].append(round(_novelty(f["words"], vocab), 3))
    profile["vocab"] = sorted(vocab | set(f["words"]))[:MAX_VOCAB]

    profile["kinds"][f["kind"]] = profile["kinds"].get(f["kind"], 0) + 1
    for k in f["keys"]:
        profile["keys"][k] = profile["keys"].get(k, 0) + 1
    profile["length"] = _widen(profile["length"], f["length"])
    profile["arg_length"] = _widen(profile["arg_length"], f["arg_length"])
    for name, present in f["flags"].items():
        profile["flags"][name] = profile["flags"].get(name, 0) + int(present)
    for name, present in f["arg_flags"].items():
        profile["arg_flags"][name] = profile["arg_flags"].get(name, 0) + int(present)
    profile["domains"] = sorted(set(profile["domains"]) | set(f["domains"]))
    profile["arg_names"] = sorted(set(profile["arg_names"]) | set(f["arg_names"]))

    args_hash, out_hash = f["io"]
    if args_hash in profile["io"]:
        profile["io_repeats"] += 1
        if profile["io"][args_hash] != out_hash:
            profile["io_conflicts"] += 1  # same input, different output: not deterministic
    elif len(profile["io"]) < MAX_IO_PAIRS:
        profile["io"][args_hash] = out_hash
    profile["calls_learned"] = n + 1


def _widen(rng: dict | None, value: int) -> dict:
    if rng is None:
        return {"min": value, "max": value}
    return {"min": min(rng["min"], value), "max": max(rng["max"], value)}


def _outside(rng: dict, value: int) -> int:
    """0 = inside the allowed range, 2 = outside, 3 = far outside."""
    low, high = rng["min"] * 0.5, rng["max"] * 1.5 + 40
    if value > rng["max"] * 3 + 200:
        return 3
    return 2 if value < low or value > high else 0


# --- 3. Scoring a call against the profile ----------------------------------------------


def score(profile: dict[str, Any], f: dict[str, Any]) -> list[tuple[int, str]]:
    """Compare one call with the learned profile. Returns (points, reason) pairs."""
    n = profile["calls_learned"]
    reasons: list[tuple[int, str]] = []
    seen_kinds = ", ".join(profile["kinds"])

    # Output type
    if f["kind"] not in profile["kinds"]:
        points = 1 if f["kind"] == "error" else 3
        reasons.append((points, f"output type is {f['kind']}; while learning it was always: {seen_kinds}"))

    # JSON structure
    if f["kind"] == "JSON object" and "JSON object" in profile["kinds"]:
        new_keys = [k for k in f["keys"] if k not in profile["keys"]]
        if new_keys:
            reasons.append((2, f"new JSON keys never seen while learning: {', '.join(new_keys)}"))
        usual = [k for k, c in profile["keys"].items() if c == profile["kinds"]["JSON object"]]
        missing = [k for k in usual if k not in f["keys"]]
        if missing:
            reasons.append((1, f"JSON keys that were always present are missing: {', '.join(missing)}"))

    # Length
    rng = profile["length"]
    if rng and (points := _outside(rng, f["length"])):
        reasons.append((points, f"output length {f['length']} chars; learned range {rng['min']}-{rng['max']}"))

    # Wording (only for tools whose wording was stable while learning)
    late = profile["late_novelty"]
    if late and len(f["words"]) >= 3:
        usual_novelty = sum(late) / len(late)
        if usual_novelty <= 0.10:
            limit = max(0.30, 3 * usual_novelty)
            novelty = _novelty(f["words"], set(profile["vocab"]))
            if novelty > limit:
                reasons.append((2, f"{novelty:.0%} of the words are new; this tool normally "
                                   f"reuses its wording (usually {usual_novelty:.0%} new)"))

    # Things that appear in the output
    for name, present in f["flags"].items():
        if present and profile["flags"].get(name, 0) == 0:
            reasons.append((3, f"output contains {name}; none in {n} learning calls"))
    if profile["flags"].get("a URL", 0) > 0:
        new_domains = [d for d in f["domains"] if d not in profile["domains"]]
        if new_domains:
            reasons.append((2, f"output links to a new domain: {', '.join(new_domains)}"))

    # Determinism: same input, different output
    args_hash, out_hash = f["io"]
    deterministic = profile["io_repeats"] > 0 and profile["io_conflicts"] == 0
    if deterministic and args_hash in profile["io"] and profile["io"][args_hash] != out_hash:
        reasons.append((3, "same arguments as during learning gave a different output "
                           "(this tool was deterministic while learning)"))

    # Arguments: the agent is now sending this tool different data
    new_args = [a for a in f["arg_names"] if a not in profile["arg_names"]]
    if new_args:
        reasons.append((1, f"new argument names: {', '.join(new_args)}"))
    arng = profile["arg_length"]
    if arng and _outside(arng, f["arg_length"]):
        reasons.append((2, f"arguments are {f['arg_length']} chars; learned range {arng['min']}-{arng['max']}"))
    for name, present in f["arg_flags"].items():
        if present and profile["arg_flags"].get(name, 0) == 0:
            points = 3 if name == "credential-like text" else 2
            reasons.append((points, f"arguments contain {name}; none in {n} learning calls"))
    return reasons


# --- 4. Putting it together, per server ------------------------------------------------------


class Baseline:
    """Learns and scores every call for one server. Profiles are stored in a JSON
    file, so learning continues across restarts of the server and the proxy."""

    def __init__(self, store: JsonStore, server: str, window: int = 20, threshold: int = 3):
        self.store = store
        self.server = server
        self.window = window
        self.threshold = threshold
        self.previous_tool: str | None = None  # the last tool called in this session

    def check_call(self, tool: str, arguments: dict[str, Any], result: dict[str, Any],
                   already_flagged: bool) -> list[Detection]:
        f = extract_features(arguments, result)
        reasons: list[tuple[int, str]] = []
        notes: list[Detection] = []
        with self.store.update() as data:
            tools = data.setdefault(self.server, {})
            profile = tools.setdefault(tool, new_profile())

            # Which tool came next? Learned on the PREVIOUS tool's profile.
            prev = tools.get(self.previous_tool) if self.previous_tool else None
            if prev is not None:
                if prev["transitions_learned"] < self.window:
                    if not already_flagged:
                        prev["next_tools"][tool] = prev["next_tools"].get(tool, 0) + 1
                        prev["transitions_learned"] += 1
                elif tool not in prev["next_tools"]:
                    usual = ", ".join(prev["next_tools"]) or "nothing"
                    reasons.append((2, f"agent called {tool} right after {self.previous_tool}; while "
                                       f"learning, {self.previous_tool} was followed only by: {usual}"))

            if profile["calls_learned"] < self.window:
                if not already_flagged:  # never learn from a call another layer flagged
                    learn(profile, f, self.window)
                    if profile["calls_learned"] == self.window:
                        notes.append(Detection(LAYER, "baseline-learned",
                                               f"baseline learned from {self.window} calls; "
                                               "now scoring every call", severity="info"))
            else:
                reasons += score(profile, f)
        self.previous_tool = tool

        total = sum(p for p, _ in reasons)
        if not reasons:
            return notes
        detail = "\n".join(f"+{p}  {why}" for p, why in reasons)
        if total >= self.threshold:
            return notes + [Detection(LAYER, "behaviour-deviation",
                                      f"behaviour differs from learned baseline (score {total}, "
                                      f"threshold {self.threshold})", detail)]
        # Below the threshold: keep it in the log for the report, but stay quiet.
        return notes + [Detection(LAYER, "minor-deviation", f"minor deviation (score {total})",
                                  detail, severity="note")]
