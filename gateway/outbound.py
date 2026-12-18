"""
outbound.py - detection layer 4: outbound action rules.

Layers 1-3 look at what servers send TO the agent. They try to spot an
injection by its words, and a reworded or first-seen injection gets past them.
Layer 4 looks at what the agent sends OUT. It does not need to understand the
trick: whatever the wording, the harmful call still has to pass through the
gateway. So it guards ACTIONS, not words.

Before every tools/call is forwarded, three rules are checked:

  1. Sensitive tools. A call to a tool matching a `sensitive_tools` pattern
     (default "*/unlock_*", "*/send_*", "*/delete_*", "*/transfer_*") needs a
     human yes. For the PoC, "yes" is one-shot: `python pins.py allow server/tool`
     lets exactly ONE later call through.

  2. Cross-server taint. The gateway remembers the last RESULT_WINDOW results the
     agent received from each server, plus each server's tool descriptions. If a
     string argument of a call to server B shares MIN_MATCH or more consecutive
     characters with something server A sent, data has moved from A to B. That is
     blocked unless the policy lists "A -> B" in `allowed_flows`.
     Why descriptions too: "read the file X and pass it on" lives in a
     description, so a call whose path argument was copied from another server's
     description is also a cross-server flow.

  3. Sequence. If the policy lists "A -> B" in `blocked_sequences`, a call to B
     is refused when any of the last `sequence_window` results came from A
     (e.g. weather -> smart_home: no door action right after a weather report).

Each broken rule becomes a Detection. guard.before_call turns them into the
policy action (log / warn / block), exactly like layers 1-3.

Honest limits (each one is a strict xfail in tests/test_layer4_outbound.py):
  - Exact substring matching only: data that is paraphrased, encoded (base64...)
    or cut into pieces shorter than MIN_MATCH before it is sent is not seen.
  - Data moving between two tools of the SAME server is never a cross-server flow.
  - A sensitive tool whose name matches no pattern is treated as harmless.
  - A harmless call in between pushes the source out of a window of 1.
  - Files the agent reads with its OWN tools never pass through the gateway, so
    their contents are not a taint source.
    TODO: needs a hook in the agent (or all file access via an MCP server).
"""

import json
from collections import deque
from fnmatch import fnmatchcase
from typing import Any

from .audit import Detection
from .policy import Policy
from .store import JsonStore

LAYER = "4-outbound"
RESULT_WINDOW = 20  # results remembered per server
MIN_MATCH = 20  # shortest shared run of characters that counts as "the same data"


class Outbound:
    def __init__(self, policy: Policy, approvals: JsonStore):
        self.policy = policy
        self.approvals = approvals  # {"server/tool": number of one-shot approvals left}
        self.results: dict[str, deque[str]] = {}  # server -> texts of its recent results
        self.descriptions: dict[str, list[str]] = {}  # server -> its tools' descriptions
        self.recent_servers: deque[str] = deque(maxlen=policy.sequence_window)

    # -- what the agent has seen ---------------------------------------------------

    def remember_tools(self, server: str, tools: list[dict[str, Any]]) -> None:
        # shortcut: descriptions only, not the input schema; schema JSON boilerplate would
        # match any JSON argument. Add per-parameter descriptions if attacks move there.
        self.descriptions[server] = [t.get("description") or "" for t in tools]

    def remember_result(self, server: str, result: dict[str, Any]) -> None:
        """A tool result that reached the agent."""
        texts = [part.get("text", "") for part in result.get("content", []) if part.get("type") == "text"]
        if result.get("structuredContent") is not None:
            texts.append(json.dumps(result["structuredContent"]))
        self.results.setdefault(server, deque(maxlen=RESULT_WINDOW)).append("\n".join(texts))
        self.recent_servers.append(server)

    # -- the check -------------------------------------------------------------------

    def check(self, server: str, tool: str, arguments: Any) -> list[Detection]:
        """Detections for a call the agent wants to make. Empty list = nothing wrong."""
        found = []

        for source, sample in self._flows_into(server, arguments):
            found.append(Detection(LAYER, "cross-server-flow",
                                   f"arguments contain data that came from server '{source}' "
                                   f"(a {source} -> {server} flow the policy does not allow)",
                                   detail=f"shared text: {sample!r}"))

        for source in sorted(set(self.recent_servers)):
            if (source, server) in self.policy.blocked_sequences:
                found.append(Detection(LAYER, "blocked-sequence",
                                       f"call to '{server}' right after a result from '{source}' "
                                       f"(policy: {source} -> {server} not allowed)"))

        key = f"{server}/{tool}"
        if any(fnmatchcase(key, pattern) for pattern in self.policy.sensitive_tools):
            # Spend an approval only if nothing else is wrong with this call.
            if not found and self._take_approval(key):
                found.append(Detection(LAYER, "sensitive-tool-approved",
                                       f"{key} is sensitive; allowed once by pins.py allow", severity="info"))
            else:
                found.append(Detection(LAYER, "sensitive-tool",
                                       f"{key} is a sensitive action and needs a human yes. "
                                       f"To allow one call, run:  python pins.py allow {key}"))
        return found

    def _flows_into(self, target: str, arguments: Any) -> list[tuple[str, str]]:
        """[(source server, shared text)] for data from OTHER servers found in the arguments."""
        flows = []
        for source in sorted(set(self.results) | set(self.descriptions)):
            if source == target or (source, target) in self.policy.allowed_flows:
                continue
            seen = list(self.results.get(source, [])) + self.descriptions.get(source, [])
            for value in _strings(arguments):
                sample = next((s for text in seen if (s := _shared_run(value, text))), None)
                if sample:
                    flows.append((source, sample))
                    break  # one detection per source server is enough
        return flows

    def _take_approval(self, key: str) -> bool:
        """Use up one `pins.py allow` for this tool, if there is one."""
        with self.approvals.update() as data:
            if data.get(key, 0) < 1:
                return False
            data[key] -= 1
            if not data[key]:
                del data[key]
            return True


def _strings(value: Any):
    """Every string inside the (nested) arguments."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _shared_run(value: str, text: str) -> str | None:
    """The first MIN_MATCH-character piece of `value` that also appears in `text`."""
    # shortcut: checks every window with `in` (len(value) x len(text)); fine for PoC-sized
    # arguments, switch to a rolling hash if large arguments make calls slow.
    for i in range(len(value) - MIN_MATCH + 1):
        if value[i:i + MIN_MATCH] in text:
            return value[i:i + MIN_MATCH]
    return None
