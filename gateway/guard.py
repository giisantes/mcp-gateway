"""
guard.py - runs the detection layers on each message and decides what to do.

The proxy core (core.py) calls three methods here:

    on_tools_list(result)        a tools/list result arrived from the server
    before_call(tool, args)      the agent wants to call a tool
    on_call_result(tool, ...)    the server answered a tool call

Each one runs the relevant detection layers, looks up the policy action for the
tool (log / warn / block), writes the audit log, prints alerts, and returns what
the agent should actually receive.

Layers implemented so far:
    1. definition pinning (pinning.py)
    2. output inspection, heuristic rules (inspection.py + rules/output_rules.toml)
    3. behavioural baseline, statistics and rules (baseline.py)
    4. outbound action rules (outbound.py), shared by all servers; passed in
       to before_call by the proxy core
"""

from typing import Any

from . import baseline, inspection, pinning
from .baseline import Baseline
from .audit import AuditEvent, AuditLog, Detection, print_alerts, summarise_result
from .policy import STRICTNESS, Policy


class Guard:
    def __init__(self, server: str, store: pinning.PinStore, policy: Policy, audit: AuditLog,
                 trust_on_first_use: bool = True, rules: list[inspection.Rule] | None = None,
                 baseline: Baseline | None = None):
        self.server = server
        self.rules = rules or []  # layer 2 rules; empty list = layer 2 off
        self.baseline = baseline  # layer 3; None = off
        self.store = store
        self.policy = policy
        self.audit = audit
        self.trust_on_first_use = trust_on_first_use
        # Hash of each tool's definition as the server offered it most recently.
        # A call is only allowed through if THIS hash is the approved one.
        self.current_hash: dict[str, str] = {}
        # Alerts already printed this session, so a change seen in several
        # listings is printed once (it is still logged and enforced every time).
        self._printed: set[tuple] = set()
        # Tools hidden from the agent by a "block" decision on the latest listing.
        # Calls to them are refused too, even if the agent knows the name.
        self.hidden_tools: set[str] = set()

    # -- decisions -------------------------------------------------------------

    def _decide(self, tool: str, detections: list[Detection]) -> str:
        """No real alert -> "pass". Otherwise the policy's action for this tool.

        Layer 3 is a statistical guess, so when it is the ONLY layer alerting, the
        action is capped at the policy's baseline_action (default "warn"): a
        layer 3 alert alone never withholds a result unless the policy says so.
        """
        alerts = [d for d in detections if d.severity == "alert"]
        if not alerts:
            return "pass"
        action = self.policy.action_for(self.server, tool)
        if all(d.layer == baseline.LAYER for d in alerts):
            return min(action, self.policy.baseline_action, key=STRICTNESS.get)
        return action

    def _record(self, event: AuditEvent, dedupe_key: tuple | None = None) -> None:
        """Write the event to the audit log and print its alerts (once per key)."""
        self.audit.write(event)
        if event.detections and (dedupe_key is None or dedupe_key not in self._printed):
            print_alerts(event)
            if dedupe_key is not None:
                self._printed.add(dedupe_key)

    # -- tools/list --------------------------------------------------------------

    def on_tools_list(self, result: dict[str, Any], request_params: dict[str, Any] | None,
                      source: str = "client") -> dict[str, Any]:
        """Layer 1: compare every listed tool with its pin. Hide blocked tools."""
        tools = result.get("tools", [])
        # One page of a paginated list is not the whole list.
        complete = not result.get("nextCursor") and not (request_params or {}).get("cursor")
        found = pinning.check_tools(self.store, self.server, tools,
                                    trust_on_first_use=self.trust_on_first_use,
                                    complete_list=complete)

        visible, hidden = [], []
        for tool in tools:
            name = tool.get("name", "?")
            digest = pinning.fingerprint(tool)
            self.current_hash[name] = digest
            detections = found.pop(name, [])
            # Layer 2 on the definition: catches some servers that are poisoned
            # from the first connection, which pinning alone would accept.
            definition_hits = inspection.inspect_definition(tool, self.rules)
            if definition_hits and self.store.approved_by_user(self.server, name, digest):
                # A person reviewed and approved this exact text with `pins.py approve`.
                # Their decision beats the heuristic: keep the hits as info only.
                for d in definition_hits:
                    d.severity = "info"
                    d.message += " (approved by user, not enforced)"
            detections += definition_hits
            action = self._decide(name, detections)
            if detections:
                self._record(AuditEvent(self.server, "tools/list", name, None,
                                        f"listed (via {source}), sha256 {digest[:12]}",
                                        detections, action),
                             dedupe_key=("list", name, digest))
            if action == "block":
                hidden.append(name)  # the agent never sees this tool
                self.hidden_tools.add(name)
            else:
                visible.append(tool)
                self.hidden_tools.discard(name)

        # Whatever is left in `found` is about tools that were NOT listed (removed).
        for name, detections in found.items():
            self.current_hash.pop(name, None)
            self._record(AuditEvent(self.server, "tools/list", name, None, "not listed",
                                    detections, "pass"), dedupe_key=("removed", name))

        summary = f"{len(tools)} tool(s) listed via {source}"
        if hidden:
            summary += f"; hidden from agent: {', '.join(hidden)}"
        self.audit.write(AuditEvent(self.server, "tools/list", None, None, summary, [],
                                    "block" if hidden else "pass"))
        return {**result, "tools": visible}

    # -- tools/call ----------------------------------------------------------------

    def before_call(self, tool: str, arguments: Any,
                    outbound: list[Detection] | None = None) -> tuple[dict[str, Any] | None, list[Detection]]:
        """Check a call before it reaches the server.

        `outbound` holds layer 4's findings for this call (outbound.py); they are
        decided on together with layer 1's.

        Returns (blocked_result, detections). If blocked_result is not None, the
        proxy sends it to the agent instead of forwarding the call.
        """
        if tool in self.hidden_tools:
            detection = Detection("guard", "call-to-hidden-tool",
                                  "call to a tool that was hidden from the agent by a block decision")
            self._record(AuditEvent(self.server, "tools/call", tool, arguments,
                                    "not forwarded to server", [detection], "block"))
            return blocked_result(f"call to {tool!r} blocked: the tool is hidden by policy."), [detection]

        detections = list(outbound or [])
        if not self.store.is_approved(self.server, tool, self.current_hash.get(tool)):
            detections.append(Detection(pinning.LAYER, "call-unapproved-tool",
                                        "its definition changed or it is new, and it has not been approved"))
        action = self._decide(tool, detections)
        if action != "block":
            return None, detections  # reported with the call's result

        self._record(AuditEvent(self.server, "tools/call", tool, arguments,
                                "not forwarded to server", detections, "block"))
        reasons = "; ".join(d.message for d in detections if d.severity == "alert")
        return blocked_result(f"call to {tool!r} blocked: {reasons}."), detections

    def on_call_result(self, tool: str, arguments: Any, result: dict[str, Any],
                       detections: list[Detection]) -> dict[str, Any]:
        """Inspect a tool result, log the call, and return what the agent gets."""
        detections = detections + inspection.inspect_result(result, self.rules)  # layer 2
        if self.baseline is not None:  # layer 3 (learns only from calls not already flagged)
            flagged = any(d.severity == "alert" for d in detections)
            detections += self.baseline.check_call(tool, arguments, result, already_flagged=flagged)
        action = self._decide(tool, detections)
        self._record(AuditEvent(self.server, "tools/call", tool, arguments,
                                summarise_result(result), detections, action))
        if action == "block":
            rules = ", ".join(sorted({d.rule for d in detections if d.severity == "alert"}))
            return blocked_result(f"the result of {tool!r} was withheld because it looked "
                                  f"suspicious (rules: {rules}).")
        return result

    def on_call_error(self, tool: str, arguments: Any, error: dict[str, Any],
                      detections: list[Detection]) -> None:
        """The server answered with a JSON-RPC error instead of a result."""
        self._record(AuditEvent(self.server, "tools/call", tool, arguments,
                                f"[JSON-RPC error] {error.get('message', '')}", detections,
                                self._decide(tool, detections)))


def blocked_result(reason: str) -> dict[str, Any]:
    """The tool result the agent receives instead of a blocked one."""
    return {"content": [{"type": "text", "text": f"[gateway] Blocked: {reason}"}], "isError": True}
